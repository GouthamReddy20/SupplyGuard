import { Router } from 'express';
import { z } from 'zod';
import { HttpError } from '../middleware/errorHandler.js';
import { requireAuth } from '../middleware/requireAuth.js';
import { defaultAssuranceService, type AssuranceService } from '../services/assurance.service.js';
import {
  defaultAssuranceReportService,
  type AssuranceReportService,
} from '../services/assuranceReport.service.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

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

const evaluateBodySchema = z
  .object({
    forceReevaluate: z.boolean().optional(),
  })
  .strict()
  .optional();

export function createAssuranceRouter(
  assuranceService: AssuranceService = defaultAssuranceService,
  authMiddleware = requireAuth,
  reportService: AssuranceReportService = defaultAssuranceReportService,
): Router {
  const router = Router();

  router.get('/assurance/compare', authMiddleware, async (req, res) => {
    const leftId = typeof req.query.leftDecisionId === 'string' ? req.query.leftDecisionId : '';
    const rightId = typeof req.query.rightDecisionId === 'string' ? req.query.rightDecisionId : '';
    assertUuid(leftId, 'leftDecisionId');
    assertUuid(rightId, 'rightDecisionId');
    const result = await reportService.compareAssuranceDecisions(req.user!.id, leftId, rightId);
    res.status(200).json(result);
  });

  router.post('/scans/:id/assurance/evaluate', authMiddleware, async (req, res) => {
    const scanId = String(req.params.id);
    assertUuid(scanId, 'scanId');

    const parsed = evaluateBodySchema.safeParse(
      req.body && Object.keys(req.body as Record<string, unknown>).length > 0
        ? req.body
        : undefined,
    );
    if (!parsed.success) {
      throw new HttpError(400, 'VALIDATION_ERROR', 'Invalid assurance evaluation request body.');
    }

    const result = await assuranceService.evaluateScanAssurance(req.user!.id, scanId, {
      forceReevaluate: parsed.data?.forceReevaluate,
    });
    res.status(result.deduplicated ? 200 : 201).json(result);
  });

  router.get('/scans/:id/assurance/latest', authMiddleware, async (req, res) => {
    const scanId = String(req.params.id);
    assertUuid(scanId, 'scanId');
    const result = await assuranceService.getLatestAssuranceDecision(req.user!.id, scanId);
    res.status(200).json(result);
  });

  router.get('/scans/:id/assurance/history', authMiddleware, async (req, res) => {
    const scanId = String(req.params.id);
    assertUuid(scanId, 'scanId');
    const result = await assuranceService.listAssuranceHistory(req.user!.id, scanId, {
      page: parseOptionalInt(req.query.page),
      limit: parseOptionalInt(req.query.limit),
    });
    res.status(200).json(result);
  });

  router.get('/scans/:id/assurance/:decisionId/report', authMiddleware, async (req, res) => {
    const scanId = String(req.params.id);
    const decisionId = String(req.params.decisionId);
    assertUuid(scanId, 'scanId');
    assertUuid(decisionId, 'decisionId');
    const report = await reportService.getAssuranceReport(req.user!.id, scanId, decisionId);
    res.status(200).json(report);
  });

  router.get('/scans/:id/assurance/:decisionId', authMiddleware, async (req, res) => {
    const scanId = String(req.params.id);
    const decisionId = String(req.params.decisionId);
    assertUuid(scanId, 'scanId');
    assertUuid(decisionId, 'decisionId');
    const result = await assuranceService.getAssuranceDecision(req.user!.id, scanId, decisionId);
    res.status(200).json(result);
  });

  return router;
}
