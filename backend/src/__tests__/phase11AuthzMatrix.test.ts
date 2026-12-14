import type { NextFunction, Request, Response } from 'express';
import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import { createApp } from '../app.js';
import { prisma } from '../lib/prisma.js';
import { HttpError } from '../middleware/errorHandler.js';

const USER_A = '11111111-1111-4111-8111-111111111111';
const USER_B = '22222222-2222-4222-8222-222222222222';
const PROJ_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const SCAN_A = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const SBOM_A = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
const COMP_A = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';
const DEC_A = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee';
const PROJ_B = '99999999-9999-4999-8999-999999999999';
const SBOM_B = '88888888-8888-4888-8888-888888888888';
const DEC_B = '77777777-7777-4777-8777-777777777777';

function buildMultiTenantApp() {
  const denyIfNotA = (ownerId: string, code: string, msg: string) => {
    if (ownerId !== USER_A) throw new HttpError(404, code, msg);
  };

  const auth = (req: Request, _res: Response, next: NextFunction) => {
    const userHeader = req.header('x-test-user');
    if (userHeader === 'A') {
      req.user = {
        id: USER_A,
        supabaseAuthId: USER_A,
        email: 'a@example.com',
        displayName: 'User A',
        role: 'RESEARCHER',
      };
    } else if (userHeader === 'B') {
      req.user = {
        id: USER_B,
        supabaseAuthId: USER_B,
        email: 'b@example.com',
        displayName: 'User B',
        role: 'RESEARCHER',
      };
    }
    next();
  };

  vi.spyOn(prisma.assuranceDecision, 'findFirst').mockResolvedValue(null);

  const expensiveSpy = vi.fn();

  return {
    expensiveSpy,
    app: createApp({
      authMiddleware: auth,
      projectService: {
        createProject: vi.fn(async (ownerId) => ({
          id: ownerId === USER_A ? PROJ_A : PROJ_B,
          name: `proj-${ownerId.slice(0, 4)}`,
          repoUrl: 'https://github.com/octocat/Hello-World',
          repoOwner: 'octocat',
          repoName: 'Hello-World',
          defaultBranch: 'main',
          defaultPolicyId: null,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        })),
        listProjects: vi.fn(async (ownerId) => ({
          items: ownerId === USER_A ? [{ id: PROJ_A, name: 'A-only' }] : [],
          pagination: {
            page: 1,
            limit: 10,
            total: ownerId === USER_A ? 1 : 0,
            totalPages: ownerId === USER_A ? 1 : 0,
          },
        })) as never,
        getProjectById: vi.fn(async (ownerId, projectId) => {
          if (projectId === PROJ_A) denyIfNotA(ownerId, 'PROJECT_NOT_FOUND', 'Project not found.');
          throw new HttpError(404, 'PROJECT_NOT_FOUND', 'Project not found.');
        }) as never,
        deleteProject: vi.fn(async (ownerId, projectId) => {
          if (projectId === PROJ_A) denyIfNotA(ownerId, 'PROJECT_NOT_FOUND', 'Project not found.');
          throw new HttpError(404, 'PROJECT_NOT_FOUND', 'Project not found.');
        }),
      },
      scanService: {
        createScan: vi.fn(async (ownerId, projectId) => {
          if (projectId === PROJ_A) denyIfNotA(ownerId, 'PROJECT_NOT_FOUND', 'Project not found.');
          throw new HttpError(404, 'PROJECT_NOT_FOUND', 'Project not found.');
        }) as never,
        listProjectScans: vi.fn(async (ownerId, projectId) => {
          if (projectId === PROJ_A) denyIfNotA(ownerId, 'PROJECT_NOT_FOUND', 'Project not found.');
          throw new HttpError(404, 'PROJECT_NOT_FOUND', 'Project not found.');
        }) as never,
        getScanById: vi.fn(async (ownerId, scanId) => {
          if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
          throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
        }) as never,
      },
      runnerService: {
        dispatchScan: vi.fn(async (ownerId, scanId) => {
          if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
          expensiveSpy();
          return {} as never;
        }),
        reconcileAndIngestRun: vi.fn(async (ownerId, scanId) => {
          if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
          expensiveSpy();
          return {} as never;
        }),
      },
      sbomService: {
        ingestGeneratedSboms: vi.fn(async (ownerId, scanId) => {
          if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
          expensiveSpy();
          return [];
        }),
        importUserSbom: vi.fn(async (ownerId, scanId) => {
          if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
          expensiveSpy();
          return {} as never;
        }),
        listScanSboms: vi.fn(async (ownerId, scanId) => {
          if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
          return [];
        }),
        compareSboms: vi.fn(async (ownerId, leftId, rightId) => {
          if (ownerId !== USER_A || (leftId !== SBOM_A && rightId !== SBOM_A)) {
            throw new HttpError(404, 'SBOM_NOT_FOUND', 'SBOM not found.');
          }
          if (leftId === SBOM_A && rightId === SBOM_B) {
            throw new HttpError(404, 'SBOM_NOT_FOUND', 'SBOM not found.');
          }
          return {} as never;
        }),
        getComponentNeighborhood: vi.fn(async (ownerId, sbomId, componentId) => {
          if (sbomId === SBOM_A) denyIfNotA(ownerId, 'SBOM_NOT_FOUND', 'SBOM not found.');
          if (componentId !== COMP_A) throw new HttpError(404, 'COMPONENT_NOT_FOUND', 'Not found.');
          return {} as never;
        }),
        getSbomDetail: vi.fn(async (ownerId, sbomId) => {
          if (sbomId === SBOM_A) denyIfNotA(ownerId, 'SBOM_NOT_FOUND', 'SBOM not found.');
          throw new HttpError(404, 'SBOM_NOT_FOUND', 'SBOM not found.');
        }),
      },
      qualityService: {
        analyzeScanQuality: vi.fn(async (ownerId, scanId) => {
          if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
          expensiveSpy();
          return { results: [] };
        }),
        listScanQualityFindings: vi.fn(async (ownerId, scanId) => {
          if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
          return { findings: [], pagination: { page: 1, limit: 50, total: 0, totalPages: 1 } };
        }),
        getSbomQuality: vi.fn(async (ownerId, sbomId) => {
          if (sbomId === SBOM_A) denyIfNotA(ownerId, 'SBOM_NOT_FOUND', 'SBOM not found.');
          throw new HttpError(404, 'SBOM_NOT_FOUND', 'SBOM not found.');
        }),
      },
      findingsOptions: {
        vulnerabilityService: {
          analyzeScanVulnerabilities: vi.fn(async (ownerId, scanId) => {
            if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
            expensiveSpy();
            return {} as never;
          }),
          listScanVulnerabilities: vi.fn(async (ownerId, scanId) => {
            if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
            return {
              analysisRunId: null,
              summary: null,
              findings: [],
              pagination: { page: 1, limit: 50, total: 0, totalPages: 1 },
            };
          }),
        },
        licenseService: {
          analyzeScanLicenses: vi.fn(async (ownerId, scanId) => {
            if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
            expensiveSpy();
            return {} as never;
          }),
          listScanLicenses: vi.fn(async (ownerId, scanId) => {
            if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
            return {
              analysisRunId: null,
              summary: null,
              findings: [],
              pagination: { page: 1, limit: 50, total: 0, totalPages: 1 },
            };
          }),
        },
        metadataService: {
          analyzeScanMetadata: vi.fn(async (ownerId, scanId) => {
            if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
            expensiveSpy();
            return {} as never;
          }),
          listScanMetadata: vi.fn(async (ownerId, scanId) => {
            if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
            return {
              analysisRunId: null,
              summary: null,
              findings: [],
              pagination: { page: 1, limit: 50, total: 0, totalPages: 1 },
            };
          }),
        },
      },
      assuranceService: {
        evaluateScanAssurance: vi.fn(async (ownerId, scanId) => {
          if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
          expensiveSpy();
          return {} as never;
        }),
        getLatestAssuranceDecision: vi.fn(async (ownerId, scanId) => {
          if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
          return {} as never;
        }),
        listAssuranceHistory: vi.fn(async (ownerId, scanId) => {
          if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
          return { decisions: [], pagination: { page: 1, limit: 20, total: 0, totalPages: 0 } };
        }),
        getAssuranceDecision: vi.fn(async (ownerId, scanId) => {
          if (scanId === SCAN_A) denyIfNotA(ownerId, 'SCAN_NOT_FOUND', 'Scan not found.');
          return {} as never;
        }),
      },
      dashboardService: {
        getOverview: vi.fn(async (ownerId) => ({
          coverage: {
            totalOwnedProjects: ownerId === USER_A ? 1 : 0,
            evaluatedProjectCount: ownerId === USER_A ? 1 : 0,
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
    }),
  };
}

const ALL_33_PROTECTED_ENDPOINTS: ReadonlyArray<{
  method: 'get' | 'post' | 'delete';
  path: string;
  body?: Record<string, unknown>;
  isResourceScoped: boolean;
}> = [
  // Auth (1)
  { method: 'get', path: '/api/v1/auth/me', isResourceScoped: false },
  // Projects (4)
  {
    method: 'post',
    path: '/api/v1/projects',
    body: { repoUrl: 'https://github.com/octocat/Hello-World' },
    isResourceScoped: false,
  },
  { method: 'get', path: '/api/v1/projects', isResourceScoped: false },
  { method: 'get', path: `/api/v1/projects/${PROJ_A}`, isResourceScoped: true },
  { method: 'delete', path: `/api/v1/projects/${PROJ_A}`, isResourceScoped: true },
  // Scans & Runner (5)
  {
    method: 'post',
    path: `/api/v1/projects/${PROJ_A}/scans`,
    body: { ref: 'main' },
    isResourceScoped: true,
  },
  { method: 'get', path: `/api/v1/projects/${PROJ_A}/scans`, isResourceScoped: true },
  { method: 'get', path: `/api/v1/scans/${SCAN_A}`, isResourceScoped: true },
  { method: 'post', path: `/api/v1/scans/${SCAN_A}/dispatch`, isResourceScoped: true },
  { method: 'post', path: `/api/v1/scans/${SCAN_A}/reconcile`, isResourceScoped: true },
  // SBOMs (6)
  {
    method: 'post',
    path: `/api/v1/scans/${SCAN_A}/sboms/ingest-generated`,
    isResourceScoped: true,
  },
  { method: 'post', path: `/api/v1/scans/${SCAN_A}/sboms/import`, isResourceScoped: true },
  { method: 'get', path: `/api/v1/scans/${SCAN_A}/sboms`, isResourceScoped: true },
  {
    method: 'get',
    path: `/api/v1/sboms/compare?leftSbomId=${SBOM_A}&rightSbomId=${SBOM_B}`,
    isResourceScoped: true,
  },
  {
    method: 'get',
    path: `/api/v1/sboms/${SBOM_A}/components/${COMP_A}/neighborhood`,
    isResourceScoped: true,
  },
  { method: 'get', path: `/api/v1/sboms/${SBOM_A}`, isResourceScoped: true },
  // Quality (3)
  { method: 'post', path: `/api/v1/scans/${SCAN_A}/quality/analyze`, isResourceScoped: true },
  { method: 'get', path: `/api/v1/scans/${SCAN_A}/quality/findings`, isResourceScoped: true },
  { method: 'get', path: `/api/v1/sboms/${SBOM_A}/quality`, isResourceScoped: true },
  // Findings & Phase 8 (7)
  {
    method: 'post',
    path: `/api/v1/scans/${SCAN_A}/analyze-vulnerabilities`,
    isResourceScoped: true,
  },
  { method: 'get', path: `/api/v1/scans/${SCAN_A}/vulnerabilities`, isResourceScoped: true },
  { method: 'post', path: `/api/v1/scans/${SCAN_A}/analyze-licenses`, isResourceScoped: true },
  { method: 'get', path: `/api/v1/scans/${SCAN_A}/licenses`, isResourceScoped: true },
  { method: 'post', path: `/api/v1/scans/${SCAN_A}/analyze-metadata`, isResourceScoped: true },
  { method: 'get', path: `/api/v1/scans/${SCAN_A}/metadata`, isResourceScoped: true },
  { method: 'get', path: `/api/v1/scans/${SCAN_A}/phase8-runs`, isResourceScoped: true },
  // Assurance & Dashboard (7)
  {
    method: 'get',
    path: `/api/v1/assurance/compare?leftDecisionId=${DEC_A}&rightDecisionId=${DEC_B}`,
    isResourceScoped: true,
  },
  { method: 'post', path: `/api/v1/scans/${SCAN_A}/assurance/evaluate`, isResourceScoped: true },
  { method: 'get', path: `/api/v1/scans/${SCAN_A}/assurance/latest`, isResourceScoped: true },
  { method: 'get', path: `/api/v1/scans/${SCAN_A}/assurance/history`, isResourceScoped: true },
  {
    method: 'get',
    path: `/api/v1/scans/${SCAN_A}/assurance/${DEC_A}/report`,
    isResourceScoped: true,
  },
  { method: 'get', path: `/api/v1/scans/${SCAN_A}/assurance/${DEC_A}`, isResourceScoped: true },
  { method: 'get', path: '/api/v1/dashboard/overview', isResourceScoped: false },
];

describe('Phase 11 Complete Multi-Tenant Authorization Matrix (33 protected endpoints)', () => {
  it('verifies all 33 protected endpoints reject unauthenticated callers (401/503 fail-closed)', async () => {
    expect(ALL_33_PROTECTED_ENDPOINTS).toHaveLength(33);
    const defaultApp = createApp();
    for (const ep of ALL_33_PROTECTED_ENDPOINTS) {
      const res = await request(defaultApp)
        [ep.method](ep.path)
        .send(ep.body ?? {});
      expect([401, 503]).toContain(res.status);
    }
    const health = await request(defaultApp).get('/api/v1/health');
    expect(health.status).toBe(200);
  });

  it('rejects Account B cross-owner and cross-ID substitution across all 29 resource-scoped endpoints with 404 before heavy processing', async () => {
    const { app, expensiveSpy } = buildMultiTenantApp();
    const scoped = ALL_33_PROTECTED_ENDPOINTS.filter((e) => e.isResourceScoped);
    expect(scoped).toHaveLength(29);

    for (const ep of scoped) {
      const reqBuilder = request(app)[ep.method](ep.path).set('x-test-user', 'B');
      const res = ep.path.endsWith('/sboms/import')
        ? await reqBuilder.attach('file', Buffer.from('{}'), 'sbom.json')
        : ep.body
          ? await reqBuilder.send(ep.body)
          : await reqBuilder;
      expect(res.status, `${ep.method.toUpperCase()} ${ep.path}`).toBe(404);
      expect(JSON.stringify(res.body)).not.toContain(PROJ_A);
      expect(JSON.stringify(res.body)).not.toContain(SCAN_A);
    }
    expect(expensiveSpy).not.toHaveBeenCalled();
  });

  it('enforces tenant-scoped isolation semantics on non-ID collection/overview endpoints', async () => {
    const { app } = buildMultiTenantApp();

    const meB = await request(app).get('/api/v1/auth/me').set('x-test-user', 'B');
    expect(meB.status).toBe(200);
    expect(meB.body.user.id).toBe(USER_B);

    const projsB = await request(app).get('/api/v1/projects').set('x-test-user', 'B');
    expect(projsB.status).toBe(200);
    expect(projsB.body.items).toEqual([]);

    const dashB = await request(app).get('/api/v1/dashboard/overview').set('x-test-user', 'B');
    expect(dashB.status).toBe(200);
    expect(dashB.body.coverage.evaluatedProjectCount).toBe(0);
    expect(dashB.body.coverage.totalOwnedProjects).toBe(0);
  });
});
