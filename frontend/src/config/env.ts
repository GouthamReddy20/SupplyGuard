export interface FrontendConfig {
  readonly apiBaseUrl: string;
  readonly supabaseUrl: string;
  readonly supabaseAnonKey: string;
  readonly isProd: boolean;
}

export type FrontendEnvResult =
  | {
      readonly ok: true;
      readonly config: FrontendConfig;
    }
  | {
      readonly ok: false;
      readonly apiBaseUrl: string;
      readonly errors: readonly string[];
      readonly isProd: boolean;
    };

export interface RawFrontendEnv {
  readonly VITE_API_BASE_URL?: string;
  readonly VITE_SUPABASE_URL?: string;
  readonly VITE_SUPABASE_ANON_KEY?: string;
  readonly PROD?: boolean;
}

const DEFAULT_DEV_API_BASE_URL = 'http://localhost:4000/api/v1';

function parseApiBaseUrl(rawValue: string | undefined, isProd: boolean, errors: string[]): string {
  const trimmed = rawValue?.trim();
  if (!trimmed) {
    if (isProd) {
      errors.push('VITE_API_BASE_URL is required in production.');
    }
    return DEFAULT_DEV_API_BASE_URL;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    errors.push('VITE_API_BASE_URL must be a valid URL.');
    return DEFAULT_DEV_API_BASE_URL;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    errors.push('VITE_API_BASE_URL must use http: or https: protocol.');
    return DEFAULT_DEV_API_BASE_URL;
  }

  if (parsed.username !== '' || parsed.password !== '') {
    errors.push('VITE_API_BASE_URL must not contain embedded credentials.');
    return DEFAULT_DEV_API_BASE_URL;
  }

  if (parsed.search !== '' || parsed.hash !== '') {
    errors.push('VITE_API_BASE_URL must not contain query parameters or hash fragments.');
    return DEFAULT_DEV_API_BASE_URL;
  }

  return trimmed.replace(/\/+$/, '');
}

function parseSupabaseUrl(rawValue: string | undefined, errors: string[]): string {
  const trimmed = rawValue?.trim();
  if (!trimmed) {
    errors.push('VITE_SUPABASE_URL is required.');
    return '';
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    errors.push('VITE_SUPABASE_URL must be a valid URL.');
    return '';
  }

  if (parsed.protocol !== 'https:') {
    errors.push('VITE_SUPABASE_URL must use https: protocol.');
    return '';
  }

  if (
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.pathname !== '/' ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    errors.push('VITE_SUPABASE_URL must be a bare https:// origin without path, query, or hash.');
    return '';
  }

  return parsed.origin;
}

export function parseFrontendEnv(raw: RawFrontendEnv = import.meta.env): FrontendEnvResult {
  const isProd = Boolean(raw.PROD);
  const errors: string[] = [];

  const apiBaseUrl = parseApiBaseUrl(raw.VITE_API_BASE_URL, isProd, errors);
  const supabaseUrl = parseSupabaseUrl(raw.VITE_SUPABASE_URL, errors);
  const supabaseAnonKey = raw.VITE_SUPABASE_ANON_KEY?.trim() ?? '';

  if (!supabaseAnonKey) {
    errors.push('VITE_SUPABASE_ANON_KEY is required.');
  }

  if (errors.length > 0) {
    return {
      ok: false,
      apiBaseUrl,
      errors,
      isProd,
    };
  }

  return {
    ok: true,
    config: {
      apiBaseUrl,
      supabaseUrl,
      supabaseAnonKey,
      isProd,
    },
  };
}

export const frontendEnv: FrontendEnvResult = parseFrontendEnv();
