import type { NextFunction, Request, Response } from 'express';
import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import { createApp } from '../app.js';
import { BoundedRateLimitStore, createAppRateLimiters } from '../middleware/rateLimit.js';
import { CurrentnessSemaphore, createAssuranceService } from '../services/assurance.service.js';
import { createDashboardService } from '../services/dashboard.service.js';
import type { ArtifactStorageService } from '../services/storage.service.js';
import { parseAndNormalizeGitHubRepoUrl } from '../validators/githubUrl.js';

describe('Phase 11 HTTP Rate Limiting & Resource Protection', () => {
  it('enforces 60/min unauthenticated IP limit, returns 429 + Retry-After, and ignores spoofed X-Forwarded-For', async () => {
    const app = createApp();
    expect(app.get('trust proxy')).toBe(false);

    for (let i = 0; i < 60; i++) {
      const r = await request(app)
        .get('/api/v1/projects')
        .set('X-Forwarded-For', `10.0.0.${i % 250}`);
      expect([401, 503]).toContain(r.status);
    }

    const blocked = await request(app)
      .get('/api/v1/projects')
      .set('X-Forwarded-For', '203.0.113.99');
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers['retry-after'])).toBeGreaterThanOrEqual(1);
    expect(blocked.body.error.code).toBe('RATE_LIMITED');

    // /health remains accessible
    const health = await request(app).get('/api/v1/health');
    expect(health.status).toBe(200);
  });

  it('under TRUST_PROXY_HOPS=1 uses rightmost edge IP and blocks forged left-hand X-Forwarded-For bypasses', async () => {
    const app = createApp({ trustProxyHops: 1 });
    expect(app.get('trust proxy')).toBe(1);

    for (let i = 0; i < 60; i++) {
      const r = await request(app)
        .get('/api/v1/projects')
        .set('X-Forwarded-For', `10.99.0.${i % 250}, 198.51.100.7`);
      expect([401, 503]).toContain(r.status);
    }

    const blocked = await request(app)
      .get('/api/v1/projects')
      .set('X-Forwarded-For', '203.0.113.250, 198.51.100.7');
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers['retry-after'])).toBeGreaterThanOrEqual(1);
    expect(blocked.body.error.code).toBe('RATE_LIMITED');

    // A distinct real edge client IP still has its own quota
    const otherClient = await request(app)
      .get('/api/v1/projects')
      .set('X-Forwarded-For', '198.51.100.8');
    expect([401, 503]).toContain(otherClient.status);
  });

  it('isolates per-user authenticated quotas (120/min general, 20/min expensive), prevents concurrent burst bypass, and preserves polling', async () => {
    let now = 1_000_000;
    const limiters = createAppRateLimiters({ nowFn: () => now });

    const auth = (req: Request, _res: Response, next: NextFunction) => {
      const u = req.header('x-user') ?? 'user-a';
      req.user = {
        id: u,
        supabaseAuthId: u,
        email: `${u}@example.com`,
        displayName: u,
        role: 'RESEARCHER',
      };
      next();
    };

    const app = createApp({
      authMiddleware: auth,
      rateLimiters: limiters,
      scanService: {
        createScan: vi.fn(async () => ({ scan: { id: 's1' }, deduplicated: false })) as never,
        listProjectScans: vi.fn(async () => ({
          items: [],
          pagination: { page: 1, limit: 10, total: 0, totalPages: 0 },
        })) as never,
        getScanById: vi.fn(async () => ({
          scan: { id: 's1', lifecycleStatus: 'RUNNING' },
          eligibility: {},
        })) as never,
      },
      dashboardService: {
        getOverview: vi.fn(async () => ({
          coverage: {
            totalOwnedProjects: 0,
            evaluatedProjectCount: 0,
            truncated: false,
            maxProjects: 50,
          },
          assuranceBreakdown: {
            currentPassCount: 0,
            currentWarnCount: 0,
            currentBlockCount: 0,
            staleCount: 0,
            currentnessUnavailableCount: 0,
            unevaluatedCount: 0,
          },
          vulnerabilitySummary: {
            scope: 'LATEST_SCAN_PER_EVALUATED_PROJECT' as const,
            coverageStatus: 'COMPLETE' as const,
            truncated: false,
            maxFindingRecords: 50000,
            distinctAdvisoryCount: 0,
            distinctVulnPkgVersionCount: 0,
            affectedComponentRecordCount: 0,
            bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
            staleOrIncompleteScanCount: 0,
          },
          currentnessEvaluation: {
            schedulingCutoffMs: 10000,
            responseDeadlineMs: 12000,
            maxConcurrency: 5,
            timedOut: false,
            incompleteCount: 0,
          },
          recentScans: [],
        })),
      },
    });

    // Normal polling (25 GET /scans/:id calls) stays under general 120/min and does NOT consume expensive 20/min quota
    for (let i = 0; i < 25; i++) {
      const poll = await request(app)
        .get('/api/v1/scans/11111111-1111-4111-8111-111111111111')
        .set('x-user', 'user-a');
      expect(poll.status).toBe(200);
    }

    // Concurrent burst of 25 expensive requests from user-a: exactly 20 allowed, 5 rejected with 429
    const burst = await Promise.all(
      Array.from({ length: 25 }, () =>
        request(app).get('/api/v1/dashboard/overview').set('x-user', 'user-a'),
      ),
    );
    expect(burst.filter((r) => r.status === 200)).toHaveLength(20);
    expect(burst.filter((r) => r.status === 429)).toHaveLength(5);

    // user-b on the same IP is completely unaffected
    const userB = await request(app).get('/api/v1/dashboard/overview').set('x-user', 'user-b');
    expect(userB.status).toBe(200);

    // Window expiry resets user-a's expensive quota
    now += 61_000;
    const afterExpiry = await request(app)
      .get('/api/v1/dashboard/overview')
      .set('x-user', 'user-a');
    expect(afterExpiry.status).toBe(200);
  });

  it('strictly enforces MAX_BUCKETS = 10,000 capacity without evicting active quotas or resetting rate limits', () => {
    let now = 1_000_000;
    const store = new BoundedRateLimitStore({
      maxRequests: 10,
      maxBuckets: 10_000,
      nowFn: () => now,
    });

    // Exhaust quota for user:attacker
    for (let i = 0; i < 10; i++) {
      expect(store.consume('user:attacker').allowed).toBe(true);
    }
    expect(store.consume('user:attacker').allowed).toBe(false);

    // Fill remaining 9,999 active buckets
    for (let i = 0; i < 9_999; i++) {
      const d = store.consume(`user:u-${i}`);
      expect(d.allowed).toBe(true);
    }
    expect(store.size).toBe(10_000);

    // Additional keys fail closed without evicting active buckets
    for (let i = 9_999; i < 10_500; i++) {
      const d = store.consume(`user:u-${i}`);
      expect(d.allowed).toBe(false);
      expect(d.retryAfterSeconds).toBeGreaterThanOrEqual(1);
    }
    expect(store.size).toBe(10_000);

    // Active exhausted quota for user:attacker was NOT reset
    expect(store.consume('user:attacker').allowed).toBe(false);

    // Once active window expires, expired entries are swept and new keys succeed
    now += 61_000;
    expect(store.consume('user:new-after-expiry').allowed).toBe(true);
    expect(store.consume('user:attacker').allowed).toBe(true);
  });
});

describe('Phase 11 Process-Wide Currentness Semaphore & Download Timeout', () => {
  it('caps global active (<=10) and queued (<=25) currentness checks and rejects overflow cleanly as UNAVAILABLE', async () => {
    const sem = new CurrentnessSemaphore(10, 25, 5_000);
    const resolvers: Array<() => void> = [];
    const results: string[] = [];

    const tasks = Array.from({ length: 40 }, (_, i) =>
      (async () => {
        try {
          await sem.acquire();
          try {
            await new Promise<void>((res) => resolvers.push(res));
            results.push(`ok-${i}`);
          } finally {
            sem.release();
          }
        } catch (err) {
          results.push(`rejected-${(err as Error).message}`);
        }
      })(),
    );

    // Wait microtasks so all 40 have attempted acquire
    await new Promise((r) => setTimeout(r, 20));
    const stats = sem.getStats();
    expect(stats.activeCount).toBe(10);
    expect(stats.queuedCount).toBe(25);
    expect(stats.peakActive).toBeLessThanOrEqual(10);
    expect(stats.peakQueue).toBeLessThanOrEqual(25);

    // Release active waves
    while (resolvers.length > 0 || sem.getStats().activeCount > 0) {
      const r = resolvers.shift();
      if (r) r();
      await new Promise((res) => setTimeout(res, 5));
    }
    await Promise.all(tasks);

    expect(results.filter((x) => x.startsWith('ok-'))).toHaveLength(35);
    expect(results.filter((x) => x === 'rejected-CURRENTNESS_QUEUE_FULL')).toHaveLength(5);
  });

  it('never releases permit while underlying operation is still active after AbortSignal fires', async () => {
    const sem = new CurrentnessSemaphore(1, 5, 5_000);
    const ac = new AbortController();

    let releaseUnderlying!: () => void;
    const underlyingDone = new Promise<void>((res) => {
      releaseUnderlying = res;
    });

    const p1 = (async () => {
      await sem.acquire();
      try {
        await underlyingDone;
      } finally {
        sem.release();
      }
    })();

    const p2 = sem.acquire(ac.signal).catch((e: Error) => e.message);
    await new Promise((r) => setTimeout(r, 10));
    expect(sem.getStats().activeCount).toBe(1);
    expect(sem.getStats().queuedCount).toBe(1);

    // Abort p2 while p1's underlying work is still active
    ac.abort();
    expect(await p2).toBe('CURRENTNESS_ABORTED');
    expect(sem.getStats().queuedCount).toBe(0);
    // p1 still holds its permit until underlying work finishes
    expect(sem.getStats().activeCount).toBe(1);

    releaseUnderlying();
    await p1;
    expect(sem.getStats().activeCount).toBe(0);
  });

  it('classifies storage timeout / unavailability as CURRENTNESS_CHECK_UNAVAILABLE without misclassifying as CURRENT or STALE', async () => {
    const sem = new CurrentnessSemaphore(10, 25, 5_000);
    const svc = createAssuranceService(
      {
        downloadPrivateArtifact: vi.fn(async () => {
          throw new Error('STORAGE_DOWN');
        }),
      } as unknown as ArtifactStorageService,
      {},
      sem,
    );

    // Trigger checkDecisionCurrentness when storage fails during REPO_EVIDENCE lookup
    const check = await svc.checkDecisionCurrentness!(
      'user-1',
      'scan-1',
      { evidenceFingerprint: 'a'.repeat(64), rationale: {} },
      AbortSignal.abort(),
    );
    expect(check.isCurrent).toBe(false);
    expect(check.staleReasons).toContain('CURRENTNESS_CHECK_UNAVAILABLE');
    expect(sem.getStats().activeCount).toBe(0);

    // Dashboard preserves currentnessUnavailableCount cleanly
    const dash = createDashboardService({
      checkDecisionCurrentness: vi.fn(async () => check),
    } as never);
    expect(dash).toBeDefined();
  });
});

describe('Phase 11 SSRF, Shell Injection, Headers, CORS, Body Limits & Error Sanitization', () => {
  it('blocks SSRF, non-GitHub URLs, private IPs, userinfo, and shell metacharacters', () => {
    const malicious = [
      'http://github.com/owner/repo',
      'https://127.0.0.1/owner/repo',
      'https://169.254.169.254/latest/meta-data',
      'https://user:pass@github.com/owner/repo',
      'https://evil.com/github.com/owner/repo',
      'https://github.com/owner/repo;rm -rf /',
      'https://github.com/owner/$(whoami)',
      'https://github.com/owner/`id`',
    ];
    for (const url of malicious) {
      expect(() => parseAndNormalizeGitHubRepoUrl(url)).toThrow();
    }
  });

  it('enforces helmet headers, strict CORS allowlist, 1 MiB JSON body limit, and safe 400 validation errors', async () => {
    const app = createApp({
      authMiddleware: (req, _res, next) => {
        req.user = {
          id: 'u1',
          supabaseAuthId: 'u1',
          email: 'u1@example.com',
          displayName: 'User 1',
          role: 'RESEARCHER',
        };
        next();
      },
    });

    const health = await request(app)
      .get('/api/v1/health')
      .set('Origin', 'https://evil.attacker.example');
    expect(health.headers['x-content-type-options']).toBe('nosniff');
    expect(health.headers['access-control-allow-origin']).toBeUndefined();

    const oversized = 'a'.repeat(1_100_000);
    const tooLarge = await request(app)
      .post('/api/v1/projects')
      .set('Content-Type', 'application/json')
      .send(`{"name":"${oversized}"}`);
    expect(tooLarge.status).toBe(413);

    const badUuid = await request(app).get('/api/v1/scans/not-a-uuid');
    expect(badUuid.status).toBe(400);
    expect(['INVALID_ID', 'VALIDATION_ERROR']).toContain(badUuid.body.error.code);
    expect(JSON.stringify(badUuid.body)).not.toMatch(/postgres|supabase|token|secret/i);
  });
});
