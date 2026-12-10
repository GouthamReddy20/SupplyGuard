import { describe, expect, it } from 'vitest';
import { EnvValidationError, parseEnv } from '../config/env.js';

const validProdBase: NodeJS.ProcessEnv = {
  NODE_ENV: 'production',
  PORT: '8080',
  CORS_ORIGIN: 'https://supplyguard.vercel.app',
  DATABASE_URL: 'postgresql://supplyguard_app:placeholder@pooler.supabase.com:6543/postgres',
  DIRECT_URL: 'postgresql://postgres:placeholder@db.supabase.co:5432/postgres',
  SUPABASE_URL: 'https://example-project.supabase.co',
  SUPABASE_JWKS_URL: 'https://example-project.supabase.co/auth/v1/.well-known/jwks.json',
  SUPABASE_JWT_ISSUER: 'https://example-project.supabase.co/auth/v1',
};

describe('Environment configuration & CORS allowlist validation', () => {
  it('uses safe development defaults when optional vars are omitted', () => {
    const parsed = parseEnv({});
    expect(parsed.nodeEnv).toBe('development');
    expect(parsed.port).toBe(4000);
    expect(parsed.corsOrigins).toEqual(['http://localhost:5173']);
    expect(parsed.databaseUrl).toBeUndefined();
  });

  it('supports test environment without DB/Supabase keys', () => {
    const parsed = parseEnv({ NODE_ENV: 'test' });
    expect(parsed.nodeEnv).toBe('test');
    expect(parsed.corsOrigins).toEqual(['http://localhost:5173']);
  });

  it('parses valid production config with deduplicated HTTPS CORS origins', () => {
    const parsed = parseEnv({
      ...validProdBase,
      CORS_ORIGIN:
        'https://supplyguard.vercel.app, https://supplyguard.vercel.app/, https://admin.supplyguard.app',
    });
    expect(parsed.nodeEnv).toBe('production');
    expect(parsed.port).toBe(8080);
    expect(parsed.corsOrigins).toEqual([
      'https://supplyguard.vercel.app',
      'https://admin.supplyguard.app',
    ]);
  });

  it('rejects missing CORS_ORIGIN in production (no localhost fallback)', () => {
    const env = { ...validProdBase };
    delete env.CORS_ORIGIN;
    expect(() => parseEnv(env)).toThrow(EnvValidationError);
  });

  it('rejects wildcard CORS origins in development and production', () => {
    expect(() => parseEnv({ NODE_ENV: 'development', CORS_ORIGIN: '*' })).toThrow(
      EnvValidationError,
    );
    expect(() => parseEnv({ ...validProdBase, CORS_ORIGIN: 'https://*.vercel.app' })).toThrow(
      EnvValidationError,
    );
  });

  it('rejects localhost and http CORS origins in production', () => {
    expect(() => parseEnv({ ...validProdBase, CORS_ORIGIN: 'http://localhost:5173' })).toThrow(
      EnvValidationError,
    );
    expect(() => parseEnv({ ...validProdBase, CORS_ORIGIN: 'https://localhost:5173' })).toThrow(
      EnvValidationError,
    );
    expect(() =>
      parseEnv({ ...validProdBase, CORS_ORIGIN: 'http://supplyguard.vercel.app' }),
    ).toThrow(EnvValidationError);
  });

  it('rejects malformed CORS origins (paths, queries, credentials, empty entries)', () => {
    expect(() =>
      parseEnv({ NODE_ENV: 'development', CORS_ORIGIN: 'http://localhost:5173/app' }),
    ).toThrow(EnvValidationError);
    expect(() =>
      parseEnv({ NODE_ENV: 'development', CORS_ORIGIN: 'http://user:pass@localhost:5173' }),
    ).toThrow(EnvValidationError);
    expect(() =>
      parseEnv({ NODE_ENV: 'development', CORS_ORIGIN: 'http://localhost:5173,' }),
    ).toThrow(EnvValidationError);
    expect(() => parseEnv({ NODE_ENV: 'development', CORS_ORIGIN: 'not-a-url' })).toThrow(
      EnvValidationError,
    );
  });

  it('rejects missing required database or Supabase URLs in production', () => {
    for (const key of [
      'DATABASE_URL',
      'DIRECT_URL',
      'SUPABASE_URL',
      'SUPABASE_JWKS_URL',
      'SUPABASE_JWT_ISSUER',
    ] as const) {
      const env = { ...validProdBase };
      delete env[key];
      expect(() => parseEnv(env)).toThrow(EnvValidationError);
    }
  });

  it('rejects malformed optional URLs in development/test', () => {
    expect(() =>
      parseEnv({ NODE_ENV: 'development', DATABASE_URL: 'http://not-postgres:5432/db' }),
    ).toThrow(EnvValidationError);
    expect(() =>
      parseEnv({ NODE_ENV: 'test', SUPABASE_URL: 'http://insecure.supabase.co' }),
    ).toThrow(EnvValidationError);
    expect(() => parseEnv({ NODE_ENV: 'development', SUPABASE_JWKS_URL: 'not-a-url' })).toThrow(
      EnvValidationError,
    );
  });

  it('rejects invalid PORT and NODE_ENV values', () => {
    expect(() => parseEnv({ PORT: '0' })).toThrow(EnvValidationError);
    expect(() => parseEnv({ PORT: '70000' })).toThrow(EnvValidationError);
    expect(() => parseEnv({ PORT: 'abc' })).toThrow(EnvValidationError);
    expect(() => parseEnv({ NODE_ENV: 'staging' })).toThrow(EnvValidationError);
  });
});
