import type {
  DependencyContext,
  LicenseEvaluationStatus,
  MetadataFindingSeverity,
  Phase8AnalyzerType,
  VulnerabilitySeverity,
} from '@prisma/client';
import { Router } from 'express';
import { prisma } from '../lib/prisma.js';
import { HttpError } from '../middleware/errorHandler.js';
import { requireAuth } from '../middleware/requireAuth.js';
import {
  defaultLicenseAnalysisService,
  type LicenseAnalysisService,
} from '../services/licenseAnalysis.service.js';
import {
  defaultMetadataAnalysisService,
  type MetadataAnalysisService,
} from '../services/metadataAnalysis.service.js';
import {
  defaultVulnerabilityAnalysisService,
  type VulnerabilityAnalysisService,
} from '../services/vulnerabilityAnalysis.service.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VALID_VULN_SEV = new Set<VulnerabilitySeverity>([
  'CRITICAL',
  'HIGH',
  'MEDIUM',
  'LOW',
  'UNKNOWN',
]);
const VALID_DEP_CTX = new Set<DependencyContext>(['DIRECT', 'TRANSITIVE', 'UNKNOWN']);
const VALID_LIC_STATUS = new Set<LicenseEvaluationStatus>([
  'CLEAN',
  'REVIEW_WARN',
  'RESTRICTED',
  'UNCERTAIN',
]);
const VALID_ANALYZER_TYPE = new Set<Phase8AnalyzerType>(['VULNERABILITY', 'LICENSE', 'METADATA']);

function assertUuid(value: string, label: string): void {
  if (!UUID_RE.test(value)) {
    throw new HttpError(400, 'INVALID_ID', `Invalid ${label} format.`);
  }
}

function parseOptionalInt(raw: unknown): number | undefined {
  if (raw === undefined) return undefined;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1) {
    throw new HttpError(
      400,
      'INVALID_PAGINATION',
      'Pagination parameters must be positive integers.',
    );
  }
  return n;
}

export interface FindingsRouterOptions {
  vulnerabilityService?: VulnerabilityAnalysisService;
  licenseService?: LicenseAnalysisService;
  metadataService?: MetadataAnalysisService;
}

export function createFindingsRouter(
  options: FindingsRouterOptions = {},
  authMiddleware = requireAuth,
): Router {
  const router = Router();
  const vulnSvc = options.vulnerabilityService ?? defaultVulnerabilityAnalysisService;
  const licSvc = options.licenseService ?? defaultLicenseAnalysisService;
  const metaSvc = options.metadataService ?? defaultMetadataAnalysisService;

  router.post('/scans/:id/analyze-vulnerabilities', authMiddleware, async (req, res) => {
    const scanId = String(req.params.id);
    assertUuid(scanId, 'scanId');
    const result = await vulnSvc.analyzeScanVulnerabilities(req.user!.id, scanId);
    res.status(200).json(result);
  });

  router.get('/scans/:id/vulnerabilities', authMiddleware, async (req, res) => {
    const scanId = String(req.params.id);
    assertUuid(scanId, 'scanId');

    const rawSev = typeof req.query.severity === 'string' ? req.query.severity : undefined;
    if (rawSev && !VALID_VULN_SEV.has(rawSev as VulnerabilitySeverity)) {
      throw new HttpError(400, 'INVALID_FILTER', `Invalid severity "${rawSev}".`);
    }
    const rawCtx =
      typeof req.query.dependencyContext === 'string' ? req.query.dependencyContext : undefined;
    if (rawCtx && !VALID_DEP_CTX.has(rawCtx as DependencyContext)) {
      throw new HttpError(400, 'INVALID_FILTER', `Invalid dependencyContext "${rawCtx}".`);
    }
    const rawSbomId =
      typeof req.query.sbomArtifactId === 'string' ? req.query.sbomArtifactId : undefined;
    if (rawSbomId) assertUuid(rawSbomId, 'sbomArtifactId');

    const rawSearch = typeof req.query.search === 'string' ? req.query.search.trim() : undefined;
    if (rawSearch && rawSearch.length > 100) {
      throw new HttpError(400, 'INVALID_FILTER', 'search must be at most 100 characters.');
    }
    const rawMatched =
      typeof req.query.matchedOnly === 'string' ? req.query.matchedOnly : undefined;
    if (rawMatched !== undefined && rawMatched !== 'true' && rawMatched !== 'false') {
      throw new HttpError(400, 'INVALID_FILTER', 'matchedOnly must be "true" or "false".');
    }

    const result = await vulnSvc.listScanVulnerabilities(req.user!.id, scanId, {
      severity: rawSev as VulnerabilitySeverity | undefined,
      dependencyContext: rawCtx as DependencyContext | undefined,
      sbomArtifactId: rawSbomId,
      search: rawSearch,
      matchedOnly: rawMatched === undefined ? undefined : rawMatched === 'true',
      page: parseOptionalInt(req.query.page),
      limit: parseOptionalInt(req.query.limit),
    });
    res.status(200).json(result);
  });

  router.post('/scans/:id/analyze-licenses', authMiddleware, async (req, res) => {
    const scanId = String(req.params.id);
    assertUuid(scanId, 'scanId');
    const result = await licSvc.analyzeScanLicenses(req.user!.id, scanId);
    res.status(200).json(result);
  });

  router.get('/scans/:id/licenses', authMiddleware, async (req, res) => {
    const scanId = String(req.params.id);
    assertUuid(scanId, 'scanId');

    const rawStatus = typeof req.query.status === 'string' ? req.query.status : undefined;
    if (rawStatus && !VALID_LIC_STATUS.has(rawStatus as LicenseEvaluationStatus)) {
      throw new HttpError(400, 'INVALID_FILTER', `Invalid status "${rawStatus}".`);
    }
    const rawSbomId =
      typeof req.query.sbomArtifactId === 'string' ? req.query.sbomArtifactId : undefined;
    if (rawSbomId) assertUuid(rawSbomId, 'sbomArtifactId');

    const result = await licSvc.listScanLicenses(req.user!.id, scanId, {
      status: rawStatus as LicenseEvaluationStatus | undefined,
      sbomArtifactId: rawSbomId,
      page: parseOptionalInt(req.query.page),
      limit: parseOptionalInt(req.query.limit),
    });
    res.status(200).json(result);
  });

  router.post('/scans/:id/analyze-metadata', authMiddleware, async (req, res) => {
    const scanId = String(req.params.id);
    assertUuid(scanId, 'scanId');
    const result = await metaSvc.analyzeScanMetadata(req.user!.id, scanId);
    res.status(200).json(result);
  });

  router.get('/scans/:id/metadata', authMiddleware, async (req, res) => {
    const scanId = String(req.params.id);
    assertUuid(scanId, 'scanId');
    const rawSev = typeof req.query.severity === 'string' ? req.query.severity : undefined;
    if (rawSev && rawSev !== 'INFO' && rawSev !== 'WARN') {
      throw new HttpError(400, 'INVALID_FILTER', `Invalid severity "${rawSev}".`);
    }
    const rawCode = typeof req.query.code === 'string' ? req.query.code.trim() : undefined;
    if (rawCode && rawCode.length > 64) {
      throw new HttpError(400, 'INVALID_FILTER', 'code must be at most 64 characters.');
    }
    const result = await metaSvc.listScanMetadata(req.user!.id, scanId, {
      severity: rawSev as MetadataFindingSeverity | undefined,
      code: rawCode,
      page: parseOptionalInt(req.query.page),
      limit: parseOptionalInt(req.query.limit),
    });
    res.status(200).json(result);
  });

  router.get('/scans/:id/phase8-runs', authMiddleware, async (req, res) => {
    const scanId = String(req.params.id);
    assertUuid(scanId, 'scanId');
    const rawType = typeof req.query.analyzerType === 'string' ? req.query.analyzerType : undefined;
    if (rawType && !VALID_ANALYZER_TYPE.has(rawType as Phase8AnalyzerType)) {
      throw new HttpError(400, 'INVALID_FILTER', `Invalid analyzerType "${rawType}".`);
    }

    const scan = await prisma.scan.findFirst({
      where: { id: scanId, project: { ownerId: req.user!.id } },
      select: { id: true },
    });
    if (!scan) {
      throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
    }

    const runs = await prisma.phase8AnalysisRun.findMany({
      where: {
        scanId: scan.id,
        ...(rawType ? { analyzerType: rawType as Phase8AnalyzerType } : {}),
      },
      orderBy: [{ startedAt: 'desc' }, { id: 'desc' }],
      take: 25,
    });

    res.status(200).json({
      runs: runs.map((r) => ({
        id: r.id,
        scanId: r.scanId,
        analyzerType: r.analyzerType,
        status: r.status,
        inputFingerprint: r.inputFingerprint,
        policyVersion: r.policyVersion,
        reportMetadata: r.reportMetadata,
        summary: r.summary,
        errorCode: r.errorCode,
        errorMessage: r.errorMessage,
        startedAt: r.startedAt.toISOString(),
        finishedAt: r.finishedAt?.toISOString() ?? null,
      })),
    });
  });

  return router;
}
