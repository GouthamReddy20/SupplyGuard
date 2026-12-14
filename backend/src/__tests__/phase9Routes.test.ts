import express from 'express';
import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import { errorHandler, HttpError } from '../middleware/errorHandler.js';
import { createAssuranceRouter } from '../routes/assurance.route.js';
import type { AssuranceService } from '../services/assurance.service.js';

const SCAN_ID = '11111111-1111-4111-8111-111111111111';
const DEC_ID = '22222222-2222-4222-8222-222222222222';

function makeApp(svc: Partial<AssuranceService>, authenticated = true) {
  const app = express();
  app.use(express.json());
  const auth = authenticated
    ? (req: express.Request, _res: express.Response, next: express.NextFunction) => {
        req.user = {
          id: 'user-1',
          supabaseAuthId: 'sb-1',
          email: 'u1@example.com',
          displayName: null,
          role: 'RESEARCHER',
        };
        next();
      }
    : (_req: express.Request, _res: express.Response, next: express.NextFunction) =>
        next(new HttpError(401, 'UNAUTHORIZED', 'Authentication required.'));

  app.use('/api/v1', createAssuranceRouter(svc as AssuranceService, auth));
  app.use(errorHandler);
  return app;
}

describe('Phase 9 assurance routes', () => {
  it('enforces authentication and UUID validation', async () => {
    const unauth = makeApp({}, false);
    expect((await request(unauth).post(`/api/v1/scans/${SCAN_ID}/assurance/evaluate`)).status).toBe(
      401,
    );

    const app = makeApp({});
    expect((await request(app).get('/api/v1/scans/bad-id/assurance/latest')).status).toBe(400);
    expect((await request(app).get(`/api/v1/scans/${SCAN_ID}/assurance/bad-dec-id`)).status).toBe(
      400,
    );
  });

  it('returns 404 when scan or decision is not owned', async () => {
    const app = makeApp({
      getLatestAssuranceDecision: vi.fn(async () => {
        throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
      }),
      getAssuranceDecision: vi.fn(async () => {
        throw new HttpError(404, 'ASSURANCE_DECISION_NOT_FOUND', 'Assurance decision not found.');
      }),
    });

    expect((await request(app).get(`/api/v1/scans/${SCAN_ID}/assurance/latest`)).status).toBe(404);
    expect((await request(app).get(`/api/v1/scans/${SCAN_ID}/assurance/${DEC_ID}`)).status).toBe(
      404,
    );
  });

  it('evaluates assurance, returns 201/200, and lists paginated history without exposing storage keys', async () => {
    const decisionDto = {
      id: DEC_ID,
      scanId: SCAN_ID,
      policyId: 'pol-2',
      policyVersion: 'policy_v2',
      dbPolicyHash: 'a'.repeat(64),
      adapterVersion: null,
      effectivePolicyHash: 'b'.repeat(64),
      licensePolicyHash: 'c'.repeat(64),
      algorithmVersion: '1.0',
      evaluationReferenceAt: '2026-12-14T12:00:00.000Z',
      evidenceFingerprint: 'd'.repeat(64),
      evaluationFingerprint: 'e'.repeat(64),
      status: 'SUCCEEDED' as const,
      reliabilityTier: 'HIGH' as const,
      hasMinorOptionalMetadataGaps: false,
      knownRiskLevel: 'LOW' as const,
      effectiveRiskLevel: 'LOW' as const,
      coverageStatus: 'COMPLETE_CURRENT',
      decisionOutcome: 'PASS' as const,
      triggeredInvariants: [],
      rationale: { summary: 'PASS' },
      dimensionResults: [],
      errorCode: null,
      errorMessage: null,
      startedAt: '2026-12-14T12:00:00.000Z',
      finishedAt: '2026-12-14T12:00:01.000Z',
    };

    const app = makeApp({
      evaluateScanAssurance: vi
        .fn()
        .mockResolvedValueOnce({ decision: decisionDto, deduplicated: false })
        .mockResolvedValueOnce({ decision: decisionDto, deduplicated: true }),
      getLatestAssuranceDecision: vi.fn(async () => ({
        decision: decisionDto,
        isCurrent: false,
        staleReasons: ['FRESHNESS_BOUNDARY_CROSSED'],
        latestAttempt: null,
      })),
      listAssuranceHistory: vi.fn(async () => ({
        decisions: [decisionDto],
        pagination: { page: 1, limit: 20, total: 1, totalPages: 1 },
      })),
      getAssuranceDecision: vi.fn(async () => ({ decision: decisionDto })),
    });

    const evalNew = await request(app).post(`/api/v1/scans/${SCAN_ID}/assurance/evaluate`);
    expect(evalNew.status).toBe(201);
    expect(JSON.stringify(evalNew.body)).not.toContain('storageKey');

    const evalDedup = await request(app)
      .post(`/api/v1/scans/${SCAN_ID}/assurance/evaluate`)
      .send({ forceReevaluate: false });
    expect(evalDedup.status).toBe(200);
    expect(evalDedup.body.deduplicated).toBe(true);

    const latest = await request(app).get(`/api/v1/scans/${SCAN_ID}/assurance/latest`);
    expect(latest.status).toBe(200);
    expect(latest.body.isCurrent).toBe(false);
    expect(latest.body.staleReasons).toContain('FRESHNESS_BOUNDARY_CROSSED');

    const hist = await request(app).get(`/api/v1/scans/${SCAN_ID}/assurance/history?page=1`);
    expect(hist.status).toBe(200);
    expect(hist.body.decisions).toHaveLength(1);

    const detail = await request(app).get(`/api/v1/scans/${SCAN_ID}/assurance/${DEC_ID}`);
    expect(detail.status).toBe(200);
    expect(detail.body.decision.decisionOutcome).toBe('PASS');
  });
});
