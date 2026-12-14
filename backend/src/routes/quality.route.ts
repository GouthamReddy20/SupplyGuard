import type { FindingSeverity, QualityDimension } from '@prisma/client';
import { Router } from 'express';
import { HttpError } from '../middleware/errorHandler.js';
import { requireAuth } from '../middleware/requireAuth.js';
import {
  defaultQualityAnalysisService,
  type QualityAnalysisService,
} from '../services/qualityAnalysis.service.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VALID_DIMENSIONS = new Set<QualityDimension>([
  'D1_VALIDITY',
  'D2_COMPLETENESS',
  'D3_IDENTIFIERS',
  'D4_GRAPH',
  'D5_CONSISTENCY',
  'D6_PROVENANCE',
  'D7_FRESHNESS',
]);
const VALID_SEVERITIES = new Set<FindingSeverity>(['INFO', 'WARN', 'CRITICAL']);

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

export function createQualityRouter(
  qualityService: QualityAnalysisService = defaultQualityAnalysisService,
  authMiddleware = requireAuth,
): Router {
  const router = Router();

  router.post('/scans/:id/quality/analyze', authMiddleware, async (req, res) => {
    const scanId = String(req.params.id);
    assertUuid(scanId, 'scanId');
    const result = await qualityService.analyzeScanQuality(req.user!.id, scanId);
    res.status(200).json(result);
  });

  router.get('/scans/:id/quality/findings', authMiddleware, async (req, res) => {
    const scanId = String(req.params.id);
    assertUuid(scanId, 'scanId');

    const rawDim = typeof req.query.dimension === 'string' ? req.query.dimension : undefined;
    if (rawDim && !VALID_DIMENSIONS.has(rawDim as QualityDimension)) {
      throw new HttpError(400, 'INVALID_FILTER', `Invalid dimension "${rawDim}".`);
    }
    const rawSev = typeof req.query.severity === 'string' ? req.query.severity : undefined;
    if (rawSev && !VALID_SEVERITIES.has(rawSev as FindingSeverity)) {
      throw new HttpError(400, 'INVALID_FILTER', `Invalid severity "${rawSev}".`);
    }

    const result = await qualityService.listScanQualityFindings(req.user!.id, scanId, {
      dimension: rawDim as QualityDimension | undefined,
      severity: rawSev as FindingSeverity | undefined,
      page: parseOptionalInt(req.query.page),
      limit: parseOptionalInt(req.query.limit),
    });
    res.status(200).json(result);
  });

  router.get('/sboms/:sbomId/quality', authMiddleware, async (req, res) => {
    const sbomId = String(req.params.sbomId);
    assertUuid(sbomId, 'sbomId');
    const result = await qualityService.getSbomQuality(req.user!.id, sbomId, {
      page: parseOptionalInt(req.query.page),
      limit: parseOptionalInt(req.query.limit),
    });
    res.status(200).json(result);
  });

  return router;
}
