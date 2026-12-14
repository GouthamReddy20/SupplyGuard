import express from 'express';
import request from 'supertest';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { errorHandler, HttpError } from '../middleware/errorHandler.js';
import { createFindingsRouter } from '../routes/findings.route.js';
import type { LicenseAnalysisService } from '../services/licenseAnalysis.service.js';
import type { MetadataAnalysisService } from '../services/metadataAnalysis.service.js';
import type { VulnerabilityAnalysisService } from '../services/vulnerabilityAnalysis.service.js';

const SCAN_ID = '11111111-1111-4111-8111-111111111111';

function buildApp(opts: {
  vulnSvc?: Partial<VulnerabilityAnalysisService>;
  licSvc?: Partial<LicenseAnalysisService>;
  metaSvc?: Partial<MetadataAnalysisService>;
  authenticated?: boolean;
}) {
  const app = express();
  app.use(express.json());
  const auth =
    opts.authenticated === false
      ? (_req: express.Request, _res: express.Response, next: express.NextFunction) =>
          next(new HttpError(401, 'UNAUTHORIZED', 'Authentication required.'))
      : (req: express.Request, _res: express.Response, next: express.NextFunction) => {
          req.user = {
            id: 'user-1',
            supabaseAuthId: 'sb-1',
            email: 'u1@example.com',
            displayName: null,
            role: 'RESEARCHER',
          };
          next();
        };

  app.use(
    '/api',
    createFindingsRouter(
      {
        vulnerabilityService: opts.vulnSvc as VulnerabilityAnalysisService,
        licenseService: opts.licSvc as LicenseAnalysisService,
        metadataService: opts.metaSvc as MetadataAnalysisService,
      },
      auth,
    ),
  );
  app.use(errorHandler);
  return app;
}

describe('Phase 8 findings routes', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('enforces authentication on Phase 8 endpoints', async () => {
    const app = buildApp({ authenticated: false });
    const res = await request(app).post(`/api/scans/${SCAN_ID}/analyze-vulnerabilities`);
    expect(res.status).toBe(401);
  });

  it('validates UUIDs and filter query parameters', async () => {
    const app = buildApp({});
    const badId = await request(app).get('/api/scans/not-a-uuid/vulnerabilities');
    expect(badId.status).toBe(400);

    const badSev = await request(app).get(`/api/scans/${SCAN_ID}/vulnerabilities?severity=BOGUS`);
    expect(badSev.status).toBe(400);

    const badLic = await request(app).get(`/api/scans/${SCAN_ID}/licenses?status=BOGUS`);
    expect(badLic.status).toBe(400);
  });

  it('returns 404 when scan is not owned by the authenticated user', async () => {
    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue(null);
    const app = buildApp({
      vulnSvc: {
        analyzeScanVulnerabilities: vi.fn(async () => {
          throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
        }),
      },
    });

    const postRes = await request(app).post(`/api/scans/${SCAN_ID}/analyze-vulnerabilities`);
    expect(postRes.status).toBe(404);

    const runsRes = await request(app).get(`/api/scans/${SCAN_ID}/phase8-runs`);
    expect(runsRes.status).toBe(404);
  });

  it('dispatches vulnerability, license, metadata analyses and lists findings + runs', async () => {
    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue({ id: SCAN_ID } as never);
    vi.spyOn(prisma.phase8AnalysisRun, 'findMany').mockResolvedValue([
      {
        id: 'run-1',
        scanId: SCAN_ID,
        analyzerType: 'VULNERABILITY',
        status: 'SUCCEEDED_WITH_FINDINGS',
        inputFingerprint: 'fp-1',
        policyVersion: 'policy_v1',
        reportMetadata: {},
        summary: { totalRecords: 1 },
        errorCode: null,
        errorMessage: null,
        startedAt: new Date('2026-12-14T00:00:00Z'),
        finishedAt: new Date('2026-12-14T00:00:01Z'),
      },
    ] as never);

    const app = buildApp({
      vulnSvc: {
        analyzeScanVulnerabilities: vi.fn(async () => ({
          analysisRunId: 'run-1',
          status: 'SUCCEEDED_WITH_FINDINGS' as const,
          summary: {
            distinctAdvisoryCount: 1,
            distinctVulnPkgVersionCount: 1,
            affectedComponentRecordCount: 1,
            totalRecords: 1,
            bySeverity: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
            grypeVersion: '0.84.0',
            vulnDbBuiltAt: null,
            vulnDbFreshness: 'UNKNOWN' as const,
          },
        })),
        listScanVulnerabilities: vi.fn(async () => ({
          analysisRunId: 'run-1',
          summary: null,
          findings: [],
          pagination: { page: 1, limit: 25, total: 0, totalPages: 1 },
        })),
      },
      licSvc: {
        analyzeScanLicenses: vi.fn(async () => ({
          analysisRunId: 'run-2',
          status: 'SUCCEEDED_WITH_FINDINGS' as const,
          summary: {
            total: 1,
            clean: 1,
            reviewWarn: 0,
            restricted: 0,
            uncertain: 0,
            policyVersion: 'policy_v1',
          },
        })),
        listScanLicenses: vi.fn(async () => ({
          analysisRunId: 'run-2',
          summary: null,
          findings: [],
          pagination: { page: 1, limit: 25, total: 0, totalPages: 1 },
        })),
      },
      metaSvc: {
        analyzeScanMetadata: vi.fn(async () => ({
          analysisRunId: 'run-3',
          status: 'SUCCEEDED_WITH_FINDINGS' as const,
          summary: { total: 0, warnCount: 0, infoCount: 0 },
        })),
        listScanMetadata: vi.fn(async () => ({
          analysisRunId: 'run-3',
          summary: null,
          findings: [],
          pagination: { page: 1, limit: 25, total: 0, totalPages: 1 },
        })),
      },
    });

    const vPost = await request(app).post(`/api/scans/${SCAN_ID}/analyze-vulnerabilities`);
    expect(vPost.status).toBe(200);
    expect(vPost.body.status).toBe('SUCCEEDED_WITH_FINDINGS');

    const vGet = await request(app).get(`/api/scans/${SCAN_ID}/vulnerabilities?severity=HIGH`);
    expect(vGet.status).toBe(200);

    const lPost = await request(app).post(`/api/scans/${SCAN_ID}/analyze-licenses`);
    expect(lPost.status).toBe(200);

    const lGet = await request(app).get(`/api/scans/${SCAN_ID}/licenses?status=CLEAN`);
    expect(lGet.status).toBe(200);

    const mPost = await request(app).post(`/api/scans/${SCAN_ID}/analyze-metadata`);
    expect(mPost.status).toBe(200);

    const mGet = await request(app).get(`/api/scans/${SCAN_ID}/metadata`);
    expect(mGet.status).toBe(200);

    const runsRes = await request(app).get(
      `/api/scans/${SCAN_ID}/phase8-runs?analyzerType=VULNERABILITY`,
    );
    expect(runsRes.status).toBe(200);
    expect(runsRes.body.runs).toHaveLength(1);
  });
});
