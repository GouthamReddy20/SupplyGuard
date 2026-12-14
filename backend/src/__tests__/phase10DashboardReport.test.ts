import express from 'express';
import request from 'supertest';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { errorHandler, HttpError } from '../middleware/errorHandler.js';
import { createAssuranceRouter } from '../routes/assurance.route.js';
import { createDashboardRouter } from '../routes/dashboard.route.js';
import { createFindingsRouter } from '../routes/findings.route.js';
import { createSbomRouter } from '../routes/sboms.route.js';
import { createScansRouter } from '../routes/scans.route.js';
import type { AssuranceService } from '../services/assurance.service.js';
import {
  buildDeterministicRecommendations,
  createAssuranceReportService,
} from '../services/assuranceReport.service.js';
import { createDashboardService } from '../services/dashboard.service.js';

const USER_ID = '11111111-1111-4111-8111-111111111111';
const PROJ_1 = '22222222-2222-4222-8222-222222222221';
const PROJ_2 = '22222222-2222-4222-8222-222222222222';
const SCAN_1 = '33333333-3333-4333-8333-333333333331';
const SCAN_2 = '33333333-3333-4333-8333-333333333332';
const DEC_1 = '44444444-4444-4444-8444-444444444441';
const DEC_2 = '44444444-4444-4444-8444-444444444442';
const SBOM_1 = '55555555-5555-4555-8555-555555555551';
const SBOM_2 = '55555555-5555-4555-8555-555555555552';
const COMP_1 = '66666666-6666-4666-8666-666666666661';

function withAuth(authenticated = true) {
  return authenticated
    ? (req: express.Request, _res: express.Response, next: express.NextFunction) => {
        req.user = {
          id: USER_ID,
          supabaseAuthId: 'sb-1',
          email: 'researcher@example.com',
          displayName: null,
          role: 'RESEARCHER',
        };
        next();
      }
    : (_req: express.Request, _res: express.Response, next: express.NextFunction) =>
        next(new HttpError(401, 'UNAUTHORIZED', 'Authentication required.'));
}

describe('Phase 10 Dashboard, Reporting, Comparison & Filter APIs', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('enforces authentication and UUID validation across all new Phase 10 endpoints', async () => {
    const app = express();
    app.use(express.json());
    const unauth = withAuth(false);
    app.use('/api/v1', createDashboardRouter({ getOverview: vi.fn() } as never, unauth));
    app.use(
      '/api/v1',
      createAssuranceRouter({} as AssuranceService, unauth, {
        getAssuranceReport: vi.fn(),
        compareAssuranceDecisions: vi.fn(),
      } as never),
    );
    app.use('/api/v1', createSbomRouter({} as never, unauth));
    app.use(errorHandler);

    expect((await request(app).get('/api/v1/dashboard/overview')).status).toBe(401);
    expect(
      (await request(app).get(`/api/v1/scans/${SCAN_1}/assurance/${DEC_1}/report`)).status,
    ).toBe(401);
    expect(
      (
        await request(app).get(
          `/api/v1/assurance/compare?leftDecisionId=${DEC_1}&rightDecisionId=${DEC_2}`,
        )
      ).status,
    ).toBe(401);
    expect(
      (await request(app).get(`/api/v1/sboms/compare?leftSbomId=${SBOM_1}&rightSbomId=${SBOM_2}`))
        .status,
    ).toBe(401);
    expect(
      (await request(app).get(`/api/v1/sboms/${SBOM_1}/components/${COMP_1}/neighborhood`)).status,
    ).toBe(401);

    // Authenticated validation checks
    const authApp = express();
    authApp.use(express.json());
    const auth = withAuth(true);
    authApp.use(
      '/api/v1',
      createAssuranceRouter({} as AssuranceService, auth, {
        getAssuranceReport: vi.fn(),
        compareAssuranceDecisions: vi.fn(),
      } as never),
    );
    authApp.use('/api/v1', createSbomRouter({} as never, auth));
    authApp.use(errorHandler);

    expect(
      (await request(authApp).get('/api/v1/scans/bad-id/assurance/bad-dec/report')).status,
    ).toBe(400);
    expect(
      (
        await request(authApp).get(
          '/api/v1/assurance/compare?leftDecisionId=bad&rightDecisionId=bad',
        )
      ).status,
    ).toBe(400);
    expect(
      (await request(authApp).get('/api/v1/sboms/compare?leftSbomId=bad&rightSbomId=bad')).status,
    ).toBe(400);
    expect(
      (await request(authApp).get(`/api/v1/sboms/${SBOM_1}/components/not-a-uuid/neighborhood`))
        .status,
    ).toBe(400);
  });

  it('forwards Phase 10 search, scope, severity, code, matchedOnly, and status filters to services', async () => {
    const getSbomDetail = vi.fn(async () => ({
      sbom: { id: SBOM_1 },
      components: [],
      componentsPagination: { page: 1, limit: 20, total: 0, totalPages: 0 },
      edges: [],
      edgesPagination: { page: 1, limit: 20, total: 0, totalPages: 0 },
    }));
    const listScanVulnerabilities = vi.fn(async () => ({
      items: [],
      pagination: { page: 1, limit: 20, total: 0, totalPages: 0 },
    }));
    const listScanMetadata = vi.fn(async () => ({
      items: [],
      pagination: { page: 1, limit: 20, total: 0, totalPages: 0 },
    }));
    const listProjectScans = vi.fn(async () => ({
      items: [],
      pagination: { page: 1, limit: 10, total: 0, totalPages: 0 },
    }));

    const app = express();
    app.use(express.json());
    const auth = withAuth(true);
    app.use('/api/v1', createSbomRouter({ getSbomDetail } as never, auth));
    app.use(
      '/api/v1',
      createFindingsRouter(
        {
          vulnerabilityService: { listScanVulnerabilities } as never,
          licenseService: {} as never,
          metadataService: { listScanMetadata } as never,
        },
        auth,
      ),
    );
    app.use('/api/v1', createScansRouter(auth, { listProjectScans } as never, {} as never));
    app.use(errorHandler);

    const sbomRes = await request(app).get(
      `/api/v1/sboms/${SBOM_1}?search=lodash&scope=DIRECT&page=2&limit=25`,
    );
    expect(sbomRes.status).toBe(200);
    expect(getSbomDetail).toHaveBeenCalledWith(
      USER_ID,
      SBOM_1,
      expect.objectContaining({ search: 'lodash', scope: 'DIRECT', page: 2, limit: 25 }),
    );

    const vulnRes = await request(app).get(
      `/api/v1/scans/${SCAN_1}/vulnerabilities?search=CVE-2024&matchedOnly=true&severity=CRITICAL`,
    );
    expect(vulnRes.status).toBe(200);
    expect(listScanVulnerabilities).toHaveBeenCalledWith(
      USER_ID,
      SCAN_1,
      expect.objectContaining({ search: 'CVE-2024', matchedOnly: true, severity: 'CRITICAL' }),
    );

    const metaRes = await request(app).get(
      `/api/v1/scans/${SCAN_1}/metadata?severity=WARN&code=M1_MISSING_COMMIT_SHA`,
    );
    expect(metaRes.status).toBe(200);
    expect(listScanMetadata).toHaveBeenCalledWith(
      USER_ID,
      SCAN_1,
      expect.objectContaining({ severity: 'WARN', code: 'M1_MISSING_COMMIT_SHA' }),
    );

    const scansRes = await request(app).get(`/api/v1/projects/${PROJ_1}/scans?status=COMPLETED`);
    expect(scansRes.status).toBe(200);
    expect(listProjectScans).toHaveBeenCalledWith(
      USER_ID,
      PROJ_1,
      expect.objectContaining({ status: 'COMPLETED' }),
    );
  });

  it('DashboardService computes mutually exclusive buckets and globally deduplicated vulnerabilities', async () => {
    vi.spyOn(prisma.project, 'count').mockResolvedValue(3);
    vi.spyOn(prisma.project, 'findMany').mockResolvedValue([
      {
        id: PROJ_1,
        name: 'org/repo-pass',
        repoOwner: 'org',
        repoName: 'repo-pass',
        scans: [
          {
            id: SCAN_1,
            resolvedCommitSha: 'abc1234',
            lifecycleStatus: 'COMPLETED',
            createdAt: new Date('2026-12-10T10:00:00Z'),
            assuranceDecisions: [
              {
                id: DEC_1,
                status: 'SUCCEEDED',
                decisionOutcome: 'PASS',
                finishedAt: new Date('2026-12-10T10:05:00Z'),
              },
            ],
            phase8Runs: [{ id: 'run-1', status: 'SUCCEEDED_WITH_FINDINGS' }],
          },
        ],
      },
      {
        id: PROJ_2,
        name: 'org/repo-stale',
        repoOwner: 'org',
        repoName: 'repo-stale',
        scans: [
          {
            id: SCAN_2,
            resolvedCommitSha: 'def5678',
            lifecycleStatus: 'COMPLETED',
            createdAt: new Date('2026-12-10T09:00:00Z'),
            assuranceDecisions: [
              {
                id: DEC_2,
                status: 'SUCCEEDED',
                decisionOutcome: 'WARN',
                finishedAt: new Date('2026-12-10T09:05:00Z'),
              },
            ],
            phase8Runs: [{ id: 'run-2', status: 'SUCCEEDED_WITH_FINDINGS' }],
          },
        ],
      },
      {
        id: '22222222-2222-4222-8222-222222222223',
        name: 'org/repo-unevaluated',
        repoOwner: 'org',
        repoName: 'repo-unevaluated',
        scans: [],
      },
    ] as never);

    vi.spyOn(prisma.assuranceDecision, 'findFirst').mockImplementation((async (args: {
      where: { scanId: string };
    }) => {
      if (args.where.scanId === SCAN_1) {
        return { id: DEC_1, status: 'SUCCEEDED', outcome: 'PASS' };
      }
      if (args.where.scanId === SCAN_2) {
        return { id: DEC_2, status: 'SUCCEEDED', outcome: 'WARN' };
      }
      return null;
    }) as never);

    vi.spyOn(prisma.phase8AnalysisRun, 'findFirst').mockResolvedValue({
      id: 'run-1',
      status: 'SUCCEEDED',
    } as never);

    vi.spyOn(prisma.vulnerabilityFinding, 'findMany').mockResolvedValue([
      {
        vulnNamespace: 'nvd',
        primaryVulnId: 'CVE-2024-0001',
        matchGroupKey: 'nvd:CVE-2024-0001:openssl:1.0.0',
        severity: 'CRITICAL',
      },
      {
        vulnNamespace: 'nvd',
        primaryVulnId: 'CVE-2024-0001',
        matchGroupKey: 'nvd:CVE-2024-0001:openssl:1.0.0',
        severity: 'CRITICAL',
      },
      {
        vulnNamespace: 'github',
        primaryVulnId: 'GHSA-xxxx-yyyy',
        matchGroupKey: 'github:GHSA-xxxx-yyyy:lodash:4.17.20',
        severity: 'HIGH',
      },
    ] as never);

    const assuranceService = {
      checkDecisionCurrentness: vi.fn(async (_ownerId: string, scanId: string) => ({
        isCurrent: scanId === SCAN_1,
        staleReasons: scanId === SCAN_2 ? ['NEW_SBOM_ADDED'] : [],
      })),
    };

    const svc = createDashboardService(assuranceService as never);
    const overview = await svc.getOverview(USER_ID);

    expect(overview.coverage.totalOwnedProjects).toBe(3);
    expect(overview.coverage.evaluatedProjectCount).toBe(3);
    expect(overview.assuranceBreakdown.currentPassCount).toBe(1);
    expect(overview.assuranceBreakdown.staleCount).toBe(1);
    expect(overview.assuranceBreakdown.unevaluatedCount).toBe(1);
    expect(overview.vulnerabilitySummary.distinctAdvisoryCount).toBe(2);
    expect(overview.vulnerabilitySummary.distinctVulnPkgVersionCount).toBe(2);
    expect(overview.vulnerabilitySummary.bySeverity.CRITICAL).toBe(1);
    expect(overview.vulnerabilitySummary.bySeverity.HIGH).toBe(1);
  });

  it('AssuranceReportService generates deterministic recommendations and separates currentness from historical snapshot', async () => {
    const recs = buildDeterministicRecommendations({
      dimensionResults: [
        {
          dimension: 'D2_COMPLETENESS',
          applicability: 'APPLICABLE',
          status: 'WARN',
          reasonCodes: ['D2_NTIA_MISSING_SUPPLIER'],
        },
      ],
      triggeredInvariants: [
        {
          name: 'CRITICAL_VULN_PRESENT',
          code: 'INV_CRITICAL_VULN',
          outcome: 'BLOCK',
          message: 'Critical vulnerability detected',
        },
      ],
      snapshot: {
        phase8: {
          vulnerability: {
            coverageStatus: 'CURRENT',
            vulnDbFreshness: 'KNOWN',
            vulnDbBuiltAt: null,
          },
          license: { coverageStatus: 'CURRENT' },
          metadata: { coverageStatus: 'CURRENT' },
          vulnBySeverity: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
          unmatchedVulnCount: 0,
          directHighCritVulnCount: 0,
          licenseByStatus: { CLEAN: 0, REVIEW_WARN: 0, RESTRICTED: 0, UNCERTAIN: 0 },
          metadataWarnCount: 0,
        },
      } as never,
    });

    expect(recs.length).toBeGreaterThanOrEqual(2);
    expect(recs[0]?.severity).toBe('BLOCK');

    vi.spyOn(prisma.assuranceDecision, 'findFirst').mockResolvedValue({
      id: DEC_1,
      scanId: SCAN_1,
      policyId: 'pol-1',
      policyVersion: 'policy_v2',
      dbPolicyHash: 'h1',
      adapterVersion: '1.0',
      effectivePolicyHash: 'h2',
      licensePolicyHash: 'h3',
      algorithmVersion: '1.0',
      evaluationReferenceAt: new Date('2026-12-10T10:00:00Z'),
      evidenceFingerprint: 'efp',
      evaluationFingerprint: 'evfp',
      status: 'SUCCEEDED',
      outcome: 'BLOCK',
      reliabilityTier: 'LOW',
      knownRiskLevel: 'HIGH',
      securityRiskLevel: 'CRITICAL',
      rationaleCodes: ['INVARIANT_CRITICAL_VULN'],
      triggeredInvariants: [],
      effectivePolicySnapshot: {},
      inputSnapshot: {
        sboms: [{ id: SBOM_1 }],
        phase8: {
          vulnerability: {
            coverageStatus: 'CURRENT',
            vulnDbFreshness: 'KNOWN',
            vulnDbBuiltAt: null,
          },
          license: { coverageStatus: 'CURRENT' },
          metadata: { coverageStatus: 'CURRENT' },
          vulnBySeverity: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
          unmatchedVulnCount: 0,
          directHighCritVulnCount: 0,
          licenseByStatus: { CLEAN: 0, REVIEW_WARN: 0, RESTRICTED: 0, UNCERTAIN: 0 },
          metadataWarnCount: 0,
        },
      },
      evaluatedAt: new Date('2026-12-10T10:00:00Z'),
      startedAt: new Date('2026-12-10T10:00:00Z'),
      finishedAt: new Date('2026-12-10T10:00:01Z'),
      hasMinorOptionalMetadataGaps: false,
      coverageStatus: 'COMPLETE',
      rationale: null,
      errorCode: null,
      errorMessage: null,
      createdAt: new Date('2026-12-10T10:00:00Z'),
      dimensionResults: [],
      scan: {
        id: SCAN_1,
        requestedRef: 'main',
        resolvedCommitSha: 'abc1234',
        lifecycleStatus: 'COMPLETED',
        createdAt: new Date('2026-12-10T09:50:00Z'),
        project: {
          id: PROJ_1,
          name: 'org/repo',
          repoOwner: 'org',
          repoName: 'repo',
        },
      },
    } as never);

    const svc = createAssuranceReportService({
      checkDecisionCurrentness: vi.fn(async () => ({
        isCurrent: false,
        staleReasons: ['POLICY_CHANGED'],
      })),
    } as never);

    const report = await svc.getAssuranceReport(USER_ID, SCAN_1, DEC_1);
    expect(report.reportVersion).toBe('1.0');
    expect(report.recommendationMapperVersion).toBe('1.0');
    expect(report.currentness.isCurrent).toBe(false);
    expect(report.currentness.staleReasons).toEqual(['POLICY_CHANGED']);
    expect(report.recommendations.length).toBeGreaterThanOrEqual(1);
  });
});
