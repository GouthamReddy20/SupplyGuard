import { describe, expect, it } from 'vitest';
import { EnvValidationError, parseEnv } from '../config/env.js';

const validProdBase: NodeJS.ProcessEnv = {
  NODE_ENV: 'production',
  PORT: '8080',
  CORS_ORIGIN: 'https://supplyguard.vercel.app',
  DATABASE_URL: 'postgresql://supplyguard_app:placeholder@pooler.supabase.com:5432/postgres',
  DIRECT_URL: 'postgresql://postgres:placeholder@pooler.supabase.com:5432/postgres',
  SUPABASE_URL: 'https://example-project.supabase.co',
};

describe('Environment configuration & CORS allowlist validation', () => {
  it('uses safe development defaults when optional vars are omitted', () => {
    const parsed = parseEnv({});
    expect(parsed.nodeEnv).toBe('development');
    expect(parsed.port).toBe(4000);
    expect(parsed.corsOrigins).toEqual(['http://localhost:5173']);
    expect(parsed.databaseUrl).toBeUndefined();
    expect(parsed.supabaseJwksUrl).toBeUndefined();
    expect(parsed.supabaseJwtIssuer).toBeUndefined();
  });

  it('supports test environment without DB/Supabase keys', () => {
    const parsed = parseEnv({ NODE_ENV: 'test' });
    expect(parsed.nodeEnv).toBe('test');
    expect(parsed.corsOrigins).toEqual(['http://localhost:5173']);
  });

  it('derives JWKS URL and JWT issuer from SUPABASE_URL when overrides are omitted', () => {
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
    expect(parsed.supabaseUrl).toBe('https://example-project.supabase.co');
    expect(parsed.supabaseJwksUrl).toBe(
      'https://example-project.supabase.co/auth/v1/.well-known/jwks.json',
    );
    expect(parsed.supabaseJwtIssuer).toBe('https://example-project.supabase.co/auth/v1');
  });

  it('accepts matching explicit SUPABASE_JWKS_URL and SUPABASE_JWT_ISSUER', () => {
    const parsed = parseEnv({
      NODE_ENV: 'development',
      SUPABASE_URL: 'https://example-project.supabase.co/',
      SUPABASE_JWKS_URL: 'https://example-project.supabase.co/auth/v1/.well-known/jwks.json',
      SUPABASE_JWT_ISSUER: 'https://example-project.supabase.co/auth/v1/',
    });
    expect(parsed.supabaseUrl).toBe('https://example-project.supabase.co');
    expect(parsed.supabaseJwksUrl).toBe(
      'https://example-project.supabase.co/auth/v1/.well-known/jwks.json',
    );
    expect(parsed.supabaseJwtIssuer).toBe('https://example-project.supabase.co/auth/v1');
  });

  it('rejects SUPABASE_JWKS_URL or SUPABASE_JWT_ISSUER when SUPABASE_URL is absent', () => {
    expect(() =>
      parseEnv({
        NODE_ENV: 'development',
        SUPABASE_JWKS_URL: 'https://example-project.supabase.co/auth/v1/.well-known/jwks.json',
        SUPABASE_JWT_ISSUER: 'https://example-project.supabase.co/auth/v1',
      }),
    ).toThrow(EnvValidationError);
    expect(() =>
      parseEnv({
        NODE_ENV: 'test',
        SUPABASE_JWT_ISSUER: 'https://example-project.supabase.co/auth/v1',
      }),
    ).toThrow(EnvValidationError);
  });

  it('rejects mismatched JWKS URL, issuer, or non-root SUPABASE_URL', () => {
    expect(() =>
      parseEnv({
        NODE_ENV: 'development',
        SUPABASE_URL: 'https://example-project.supabase.co',
        SUPABASE_JWKS_URL: 'https://other-project.supabase.co/auth/v1/.well-known/jwks.json',
      }),
    ).toThrow(EnvValidationError);
    expect(() =>
      parseEnv({
        NODE_ENV: 'development',
        SUPABASE_URL: 'https://example-project.supabase.co',
        SUPABASE_JWKS_URL: 'https://example-project.supabase.co/custom/jwks.json',
      }),
    ).toThrow(EnvValidationError);
    expect(() =>
      parseEnv({
        NODE_ENV: 'development',
        SUPABASE_URL: 'https://example-project.supabase.co',
        SUPABASE_JWT_ISSUER: 'https://other-project.supabase.co/auth/v1',
      }),
    ).toThrow(EnvValidationError);
    expect(() =>
      parseEnv({
        NODE_ENV: 'development',
        SUPABASE_URL: 'https://example-project.supabase.co/extra-path',
      }),
    ).toThrow(EnvValidationError);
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

  it('rejects missing required database or SUPABASE_URL in production', () => {
    for (const key of ['DATABASE_URL', 'SUPABASE_URL'] as const) {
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

  it('validates TRUST_PROXY_HOPS (defaults to 0, allows 0-5, rejects invalid) and allows DIRECT_URL to be omitted in production runtime', () => {
    expect(parseEnv({}).trustProxyHops).toBe(0);
    expect(parseEnv({ TRUST_PROXY_HOPS: '1' }).trustProxyHops).toBe(1);
    expect(() => parseEnv({ TRUST_PROXY_HOPS: '-1' })).toThrow(EnvValidationError);
    expect(() => parseEnv({ TRUST_PROXY_HOPS: '6' })).toThrow(EnvValidationError);
    expect(() => parseEnv({ TRUST_PROXY_HOPS: 'true' })).toThrow(EnvValidationError);
    expect(() => parseEnv({ TRUST_PROXY_HOPS: '1.5' })).toThrow(EnvValidationError);

    const { DIRECT_URL: _omitted, ...prodWithoutDirect } = validProdBase;
    void _omitted;
    const parsed = parseEnv(prodWithoutDirect);
    expect(parsed.directUrl).toBeUndefined();
    expect(parsed.databaseUrl).toBe(validProdBase.DATABASE_URL);
  });
});
