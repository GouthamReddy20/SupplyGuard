import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { Client } from 'pg';

const RUNTIME_ROLE = 'supplyguard_app';
const ROLE_NAME_PATTERN = /^[a-z][a-z0-9_]{2,30}$/;

interface RoleRow {
  rolname: string;
  rolcanlogin: boolean;
  rolsuper: boolean;
  rolcreatedb: boolean;
  rolcreaterole: boolean;
  rolbypassrls: boolean;
}

function assertValidRoleName(roleName: string): void {
  if (!ROLE_NAME_PATTERN.test(roleName) || roleName === 'postgres') {
    throw new Error(`Invalid runtime role identifier: "${roleName}".`);
  }
}

function resolveEnvPath(): string {
  const __filename = fileURLToPath(import.meta.url);
  const __dirname = path.dirname(__filename);
  return path.resolve(__dirname, '..', '.env');
}

function buildRuntimeDatabaseUrl(directUrl: string, password: string): string {
  const parsed = new URL(directUrl);
  if (parsed.protocol !== 'postgresql:' && parsed.protocol !== 'postgres:') {
    throw new Error('DIRECT_URL must use postgresql: or postgres: protocol.');
  }

  const rawUser = decodeURIComponent(parsed.username);
  const dotIndex = rawUser.indexOf('.');
  if (dotIndex <= 0 || dotIndex === rawUser.length - 1) {
    throw new Error(
      'DIRECT_URL username must follow Supabase pooler format "<role>.<project-ref>".',
    );
  }

  const projectRef = rawUser.slice(dotIndex + 1);
  const poolerUser = `${RUNTIME_ROLE}.${projectRef}`;
  const dbName = parsed.pathname && parsed.pathname !== '/' ? parsed.pathname : '/postgres';
  const port = parsed.port || '5432';

  if (port !== '5432') {
    throw new Error(`Expected Supabase Session Pooler port 5432, got ${port}.`);
  }

  return `postgresql://${encodeURIComponent(poolerUser)}:${encodeURIComponent(password)}@${parsed.hostname}:${port}${dbName}?connection_limit=5&uselibpqcompat=true&sslmode=require`;
}

function writeEnvKeyAtomically(envPath: string, key: string, value: string): void {
  const existing = fs.existsSync(envPath) ? fs.readFileSync(envPath, 'utf8') : '';
  const lineEnding = existing.includes('\r\n') ? '\r\n' : '\n';
  const lines = existing === '' ? [] : existing.split(/\r?\n/);

  let replaced = false;
  const updatedLines = lines.map((line) => {
    if (line.startsWith(`${key}=`)) {
      replaced = true;
      return `${key}=${value}`;
    }
    return line;
  });

  if (!replaced) {
    updatedLines.push(`${key}=${value}`);
  }

  const nextContent = updatedLines.join(lineEnding).replace(/(\r?\n)*$/, lineEnding);
  const tempPath = `${envPath}.tmp.${process.pid}`;
  fs.writeFileSync(tempPath, nextContent, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tempPath, envPath);
}

async function fetchRoleAttributes(client: Client, roleName: string): Promise<RoleRow | null> {
  const res = await client.query<RoleRow>(
    `SELECT rolname, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls
     FROM pg_roles
     WHERE rolname = $1`,
    [roleName],
  );
  return res.rows[0] ?? null;
}

function assertLeastPrivilegeAttributes(role: RoleRow): void {
  if (!role.rolcanlogin) {
    throw new Error(`Role ${role.rolname} must have LOGIN enabled.`);
  }
  if (role.rolsuper || role.rolcreatedb || role.rolcreaterole || role.rolbypassrls) {
    throw new Error(
      `Role ${role.rolname} has disallowed privileges: super=${role.rolsuper}, createdb=${role.rolcreatedb}, createrole=${role.rolcreaterole}, bypassrls=${role.rolbypassrls}.`,
    );
  }
}

async function canAuthenticate(connectionString: string): Promise<boolean> {
  const client = new Client({ connectionString });
  try {
    await client.connect();
    await client.query('SELECT 1');
    return true;
  } catch {
    return false;
  } finally {
    await client.end().catch(() => undefined);
  }
}

async function verifyRuntimeConnection(databaseUrl: string): Promise<void> {
  const runtimeClient = new Client({ connectionString: databaseUrl });
  await runtimeClient.connect();
  try {
    const whoami = await runtimeClient.query<{ current_user: string }>(
      'SELECT current_user AS current_user',
    );
    const currentUser = whoami.rows[0]?.current_user;
    if (currentUser !== RUNTIME_ROLE) {
      throw new Error(`Expected current_user "${RUNTIME_ROLE}", got "${currentUser}".`);
    }

    const role = await fetchRoleAttributes(runtimeClient, RUNTIME_ROLE);
    if (!role) {
      throw new Error(`Runtime role "${RUNTIME_ROLE}" not visible in pg_roles.`);
    }
    assertLeastPrivilegeAttributes(role);

    let ddlBlocked = false;
    try {
      await runtimeClient.query('CREATE TABLE public._supplyguard_ddl_probe (id int)');
    } catch (err) {
      const pgErr = err as { code?: string };
      if (pgErr.code === '42501') {
        ddlBlocked = true;
      } else {
        throw err;
      }
    }

    if (!ddlBlocked) {
      throw new Error('SECURITY VIOLATION: runtime role was able to execute CREATE TABLE.');
    }

    const grants = await runtimeClient.query<{ table_name: string; privilege_type: string }>(
      `SELECT table_name, privilege_type
       FROM information_schema.role_table_grants
       WHERE grantee = $1 AND table_schema = 'public'`,
      [RUNTIME_ROLE],
    );

    if (grants.rows.length > 0) {
      throw new Error(
        `Unexpected public table privileges found for ${RUNTIME_ROLE}: ${JSON.stringify(grants.rows)}`,
      );
    }

    console.log(
      `Verified runtime role "${RUNTIME_ROLE}": attributes={login:${role.rolcanlogin},super:${role.rolsuper},createdb:${role.rolcreatedb},createrole:${role.rolcreaterole},bypassrls:${role.rolbypassrls}}, ddlBlocked=true, unintendedPublicGrants=0.`,
    );
  } finally {
    await runtimeClient.end();
  }
}

async function main(): Promise<void> {
  assertValidRoleName(RUNTIME_ROLE);
  const envPath = resolveEnvPath();

  if (!fs.existsSync(envPath)) {
    throw new Error('backend/.env does not exist.');
  }

  const parsedEnv = dotenv.config({ path: envPath, quiet: true }).parsed ?? {};
  const directUrl = (parsedEnv.DIRECT_URL ?? '').trim();
  if (!directUrl) {
    throw new Error('DIRECT_URL is missing or empty in backend/.env.');
  }

  let runtimeDatabaseUrl = (parsedEnv.DATABASE_URL ?? '').trim();
  const adminClient = new Client({ connectionString: directUrl });
  await adminClient.connect();

  try {
    const existing = await fetchRoleAttributes(adminClient, RUNTIME_ROLE);

    if (!existing) {
      const password = randomBytes(24).toString('base64url');
      const ddlRes = await adminClient.query<{ ddl: string }>(
        `SELECT format(
           'CREATE ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L',
           $1::text,
           $2::text
         ) AS ddl`,
        [RUNTIME_ROLE, password],
      );
      const ddl = ddlRes.rows[0]?.ddl;
      if (!ddl) {
        throw new Error('Failed to construct CREATE ROLE DDL.');
      }
      await adminClient.query(ddl);
      const grantRes = await adminClient.query<{ ddl: string }>(
        `SELECT format('GRANT USAGE ON SCHEMA public TO %I', $1::text) AS ddl`,
        [RUNTIME_ROLE],
      );
      if (grantRes.rows[0]?.ddl) {
        await adminClient.query(grantRes.rows[0].ddl);
      }
      runtimeDatabaseUrl = buildRuntimeDatabaseUrl(directUrl, password);
      writeEnvKeyAtomically(envPath, 'DATABASE_URL', runtimeDatabaseUrl);
      console.log(`Created least-privilege role "${RUNTIME_ROLE}" and wrote DATABASE_URL.`);
    } else {
      assertLeastPrivilegeAttributes(existing);

      if (runtimeDatabaseUrl.length === 0) {
        throw new Error(
          `Role "${RUNTIME_ROLE}" already exists, but DATABASE_URL is missing in backend/.env. Aborting safely without rotating password.`,
        );
      }

      let parsedRuntime: URL;
      try {
        parsedRuntime = new URL(runtimeDatabaseUrl);
      } catch {
        throw new Error(
          `Role "${RUNTIME_ROLE}" already exists, but DATABASE_URL is not a valid URL. Aborting safely without rotating password.`,
        );
      }

      if (
        (parsedRuntime.protocol !== 'postgresql:' && parsedRuntime.protocol !== 'postgres:') ||
        decodeURIComponent(parsedRuntime.username).startsWith('postgres.')
      ) {
        throw new Error(
          'Invalid DATABASE_URL protocol or disallowed privileged role. Aborting safely without rotating password.',
        );
      }

      const existingWorks = await canAuthenticate(runtimeDatabaseUrl);
      if (!existingWorks) {
        throw new Error(
          `Role "${RUNTIME_ROLE}" already exists, but DATABASE_URL cannot authenticate. Aborting safely without executing ALTER ROLE ... PASSWORD.`,
        );
      }

      console.log(
        `Role "${RUNTIME_ROLE}" already exists and current DATABASE_URL authenticates cleanly; preserving existing password.`,
      );
    }
  } finally {
    await adminClient.end();
  }

  await verifyRuntimeConnection(runtimeDatabaseUrl);
}

main().catch((err) => {
  console.error('Role provisioning failed:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
