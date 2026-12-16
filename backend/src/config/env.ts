import dotenv from 'dotenv';

dotenv.config();

export type NodeEnv = 'development' | 'test' | 'production';

export interface AppEnv {
  readonly port: number;
  readonly nodeEnv: NodeEnv;
  readonly trustProxyHops: number;
  readonly corsOrigins: readonly string[];
  readonly databaseUrl?: string;
  readonly directUrl?: string;
  readonly supabaseUrl?: string;
  readonly supabaseJwksUrl?: string;
  readonly supabaseJwtIssuer?: string;
  readonly supabaseServiceRoleKey?: string;
  readonly supabaseArtifactsBucket: string;
  readonly runnerOwner?: string;
  readonly runnerRepo?: string;
  readonly runnerRepoId?: number;
  readonly runnerWorkflowId?: string;
  readonly runnerWorkflowPath: string;
  readonly githubRunnerPat?: string;
}

export class EnvValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EnvValidationError';
  }
}

const LOCAL_HOSTNAMES = new Set(['localhost', '127.0.0.1', '::1', '[::1]', '0.0.0.0']);

function parseNodeEnv(value: string | undefined): NodeEnv {
  const normalized = (value ?? 'development').trim();
  if (normalized === 'development' || normalized === 'test' || normalized === 'production') {
    return normalized;
  }
  throw new EnvValidationError(
    `Invalid NODE_ENV "${normalized}". Expected "development", "test", or "production".`,
  );
}

function parsePort(value: string | undefined): number {
  if (value === undefined || value.trim() === '') {
    return 4000;
  }
  const parsed = Number(value.trim());
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
    throw new EnvValidationError(
      `Invalid PORT "${value}". Expected an integer between 1 and 65535.`,
    );
  }
  return parsed;
}

function parseTrustProxyHops(value: string | undefined): number {
  if (value === undefined || value.trim() === '') {
    return 0;
  }
  const parsed = Number(value.trim());
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > 5) {
    throw new EnvValidationError(
      `Invalid TRUST_PROXY_HOPS "${value}". Expected an integer between 0 and 5.`,
    );
  }
  return parsed;
}

function parseCorsOrigins(raw: string | undefined, nodeEnv: NodeEnv): readonly string[] {
  if (raw === undefined || raw.trim() === '') {
    if (nodeEnv === 'production') {
      throw new EnvValidationError(
        'CORS_ORIGIN is required in production and must not fall back to localhost or wildcard.',
      );
    }
    return ['http://localhost:5173'];
  }

  const entries = raw.split(',').map((entry) => entry.trim());
  if (entries.some((entry) => entry.length === 0)) {
    throw new EnvValidationError(
      'CORS_ORIGIN contains an empty entry. Remove leading, trailing, or consecutive commas.',
    );
  }

  const normalizedOrigins: string[] = [];
  for (const entry of entries) {
    if (entry === '*' || entry.includes('*')) {
      throw new EnvValidationError(
        `CORS_ORIGIN "${entry}" is invalid. Wildcard origins are not permitted.`,
      );
    }

    let parsed: URL;
    try {
      parsed = new URL(entry);
    } catch {
      throw new EnvValidationError(`CORS_ORIGIN "${entry}" is not a valid URL.`);
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new EnvValidationError(`CORS_ORIGIN "${entry}" must use http: or https: protocol.`);
    }

    if (parsed.username !== '' || parsed.password !== '') {
      throw new EnvValidationError(`CORS_ORIGIN "${entry}" must not include embedded credentials.`);
    }

    if (parsed.pathname !== '/' || parsed.search !== '' || parsed.hash !== '') {
      throw new EnvValidationError(
        `CORS_ORIGIN "${entry}" must be a bare origin without path, query, or hash.`,
      );
    }

    if (nodeEnv === 'production') {
      if (parsed.protocol !== 'https:') {
        throw new EnvValidationError(`CORS_ORIGIN "${entry}" must use https: in production.`);
      }
      if (LOCAL_HOSTNAMES.has(parsed.hostname.toLowerCase())) {
        throw new EnvValidationError(
          `CORS_ORIGIN "${entry}" must not use a localhost/loopback origin in production.`,
        );
      }
    }

    normalizedOrigins.push(parsed.origin);
  }

  return Array.from(new Set(normalizedOrigins));
}

function validateUrl(
  name: string,
  value: string | undefined,
  allowedProtocols: readonly string[],
  required: boolean,
): string | undefined {
  const trimmed = value?.trim();
  if (!trimmed) {
    if (required) {
      throw new EnvValidationError(`${name} is required in production.`);
    }
    return undefined;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new EnvValidationError(`${name} must be a valid URL.`);
  }

  if (!allowedProtocols.includes(parsed.protocol)) {
    throw new EnvValidationError(`${name} must use one of [${allowedProtocols.join(', ')}].`);
  }

  return trimmed;
}

function parseSupabaseAuthConfig(
  raw: NodeJS.ProcessEnv,
  isProd: boolean,
): {
  supabaseUrl?: string;
  supabaseJwksUrl?: string;
  supabaseJwtIssuer?: string;
} {
  const rawSupabaseUrl = validateUrl('SUPABASE_URL', raw.SUPABASE_URL, ['https:'], isProd);
  const rawJwksUrl = validateUrl('SUPABASE_JWKS_URL', raw.SUPABASE_JWKS_URL, ['https:'], false);
  const rawJwtIssuer = validateUrl(
    'SUPABASE_JWT_ISSUER',
    raw.SUPABASE_JWT_ISSUER,
    ['https:'],
    false,
  );

  if (!rawSupabaseUrl) {
    if (rawJwksUrl || rawJwtIssuer) {
      throw new EnvValidationError(
        'SUPABASE_URL is required when SUPABASE_JWKS_URL or SUPABASE_JWT_ISSUER is configured.',
      );
    }
    return {};
  }

  const parsedBase = new URL(rawSupabaseUrl);
  if (
    parsedBase.username !== '' ||
    parsedBase.password !== '' ||
    parsedBase.pathname !== '/' ||
    parsedBase.search !== '' ||
    parsedBase.hash !== ''
  ) {
    throw new EnvValidationError(
      'SUPABASE_URL must be a bare https:// origin without path, query, hash, or credentials.',
    );
  }

  const supabaseUrl = parsedBase.origin;
  const expectedJwksUrl = `${supabaseUrl}/auth/v1/.well-known/jwks.json`;
  const expectedJwtIssuer = `${supabaseUrl}/auth/v1`;

  if (rawJwksUrl) {
    const parsedJwks = new URL(rawJwksUrl);
    if (
      parsedJwks.origin !== supabaseUrl ||
      parsedJwks.pathname !== '/auth/v1/.well-known/jwks.json' ||
      parsedJwks.search !== '' ||
      parsedJwks.hash !== ''
    ) {
      throw new EnvValidationError(`SUPABASE_JWKS_URL must match "${expectedJwksUrl}".`);
    }
  }

  if (rawJwtIssuer) {
    const normalizedIssuer = rawJwtIssuer.replace(/\/+$/, '');
    if (normalizedIssuer !== expectedJwtIssuer) {
      throw new EnvValidationError(`SUPABASE_JWT_ISSUER must match "${expectedJwtIssuer}".`);
    }
  }

  return {
    supabaseUrl,
    supabaseJwksUrl: expectedJwksUrl,
    supabaseJwtIssuer: expectedJwtIssuer,
  };
}

export function parseEnv(raw: NodeJS.ProcessEnv): AppEnv {
  const nodeEnv = parseNodeEnv(raw.NODE_ENV);
  const port = parsePort(raw.PORT);
  const trustProxyHops = parseTrustProxyHops(raw.TRUST_PROXY_HOPS);
  const corsOrigins = parseCorsOrigins(raw.CORS_ORIGIN, nodeEnv);
  const isProd = nodeEnv === 'production';

  const databaseUrl = validateUrl(
    'DATABASE_URL',
    raw.DATABASE_URL,
    ['postgresql:', 'postgres:'],
    isProd,
  );
  // DIRECT_URL is only used by Prisma CLI migrations, never by the hosted runtime.
  const directUrl = validateUrl('DIRECT_URL', raw.DIRECT_URL, ['postgresql:', 'postgres:'], false);
  const { supabaseUrl, supabaseJwksUrl, supabaseJwtIssuer } = parseSupabaseAuthConfig(raw, isProd);

  const rawRepoId = raw.SUPPLYGUARD_RUNNER_REPO_ID?.trim();
  let runnerRepoId: number | undefined;
  if (rawRepoId) {
    const parsedRepoId = Number(rawRepoId);
    if (!Number.isInteger(parsedRepoId) || parsedRepoId <= 0) {
      throw new EnvValidationError('SUPPLYGUARD_RUNNER_REPO_ID must be a positive integer.');
    }
    runnerRepoId = parsedRepoId;
  }

  return {
    port,
    nodeEnv,
    trustProxyHops,
    corsOrigins,
    databaseUrl,
    directUrl,
    supabaseUrl,
    supabaseJwksUrl,
    supabaseJwtIssuer,
    supabaseServiceRoleKey: raw.SUPABASE_SERVICE_ROLE_KEY?.trim() || undefined,
    supabaseArtifactsBucket: raw.SUPABASE_ARTIFACTS_BUCKET?.trim() || 'supplyguard-artifacts',
    runnerOwner: raw.SUPPLYGUARD_RUNNER_OWNER?.trim() || undefined,
    runnerRepo: raw.SUPPLYGUARD_RUNNER_REPO?.trim() || undefined,
    runnerRepoId,
    runnerWorkflowId: raw.SUPPLYGUARD_WORKFLOW_ID?.trim() || undefined,
    runnerWorkflowPath: raw.SUPPLYGUARD_WORKFLOW_PATH?.trim() || '.github/workflows/analyze.yml',
    githubRunnerPat: raw.GITHUB_RUNNER_PAT?.trim() || undefined,
  };
}

export const env: AppEnv = parseEnv(process.env);
