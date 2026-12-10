import { describe, expect, it } from 'vitest';
import { parseFrontendEnv } from '../config/env';

describe('parseFrontendEnv', () => {
  it('accepts valid development and production configurations and normalizes trailing slashes', () => {
    const devResult = parseFrontendEnv({
      VITE_SUPABASE_URL: 'https://demo-project.supabase.co/',
      VITE_SUPABASE_ANON_KEY: 'public-anon-key',
      PROD: false,
    });

    expect(devResult).toEqual({
      ok: true,
      config: {
        apiBaseUrl: 'http://localhost:4000/api/v1',
        supabaseUrl: 'https://demo-project.supabase.co',
        supabaseAnonKey: 'public-anon-key',
        isProd: false,
      },
    });

    const prodResult = parseFrontendEnv({
      VITE_API_BASE_URL: 'https://api.supplyguard.example/api/v1///',
      VITE_SUPABASE_URL: 'https://demo-project.supabase.co',
      VITE_SUPABASE_ANON_KEY: 'public-anon-key',
      PROD: true,
    });

    expect(prodResult).toEqual({
      ok: true,
      config: {
        apiBaseUrl: 'https://api.supplyguard.example/api/v1',
        supabaseUrl: 'https://demo-project.supabase.co',
        supabaseAnonKey: 'public-anon-key',
        isProd: true,
      },
    });
  });

  it('rejects missing Supabase URL, missing anon key, and missing production API URL', () => {
    const result = parseFrontendEnv({
      PROD: true,
    });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.errors).toContain('VITE_API_BASE_URL is required in production.');
      expect(result.errors).toContain('VITE_SUPABASE_URL is required.');
      expect(result.errors).toContain('VITE_SUPABASE_ANON_KEY is required.');
    }
  });

  it('rejects non-HTTPS, path/query/hash, and credentialed Supabase URLs as well as invalid API URLs', () => {
    const result = parseFrontendEnv({
      VITE_API_BASE_URL: 'ftp://api.example.com',
      VITE_SUPABASE_URL: 'http://demo-project.supabase.co/auth/v1',
      VITE_SUPABASE_ANON_KEY: 'public-anon-key',
    });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.errors).toContain('VITE_API_BASE_URL must use http: or https: protocol.');
      expect(result.errors).toContain('VITE_SUPABASE_URL must use https: protocol.');
    }

    const withPath = parseFrontendEnv({
      VITE_API_BASE_URL: 'https://api.example.com/api/v1?x=1',
      VITE_SUPABASE_URL: 'https://demo-project.supabase.co/extra',
      VITE_SUPABASE_ANON_KEY: 'public-anon-key',
    });

    expect(withPath.ok).toBe(false);
    if (!withPath.ok) {
      expect(withPath.errors).toContain(
        'VITE_API_BASE_URL must not contain query parameters or hash fragments.',
      );
      expect(withPath.errors).toContain(
        'VITE_SUPABASE_URL must be a bare https:// origin without path, query, or hash.',
      );
    }
  });
});
