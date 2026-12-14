import { Router, type RequestHandler } from 'express';
import { getAuthenticatedUser, requireAuth } from '../middleware/requireAuth.js';
import {
  defaultRunnerDispatchService,
  type RunnerDispatchService,
} from '../services/runnerDispatch.service.js';
import { defaultScanService, type ScanService } from '../services/scan.service.js';
import { formatZodValidationError, projectIdParamsSchema } from '../validators/project.schema.js';
import {
  createScanBodySchema,
  listScansQuerySchema,
  parseIdempotencyKeyHeader,
  scanIdParamsSchema,
} from '../validators/scan.schema.js';

export function createScansRouter(
  authMiddleware: RequestHandler = requireAuth,
  scanService: ScanService = defaultScanService,
  runnerService: RunnerDispatchService = defaultRunnerDispatchService,
): Router {
  const router = Router();

  router.post('/projects/:id/scans', authMiddleware, async (req, res) => {
    const user = getAuthenticatedUser(req);
    const params = projectIdParamsSchema.safeParse(req.params);
    if (!params.success) {
      throw formatZodValidationError(params.error);
    }

    const body = createScanBodySchema.safeParse(req.body ?? {});
    if (!body.success) {
      throw formatZodValidationError(body.error);
    }

    const idempotencyKey = parseIdempotencyKeyHeader(req.header('idempotency-key'));
    const result = await scanService.createScan(user.id, params.data.id, {
      ref: body.data.ref,
      idempotencyKey,
    });

    res.status(result.deduplicated ? 200 : 202).json(result);
  });

  router.get('/projects/:id/scans', authMiddleware, async (req, res) => {
    const user = getAuthenticatedUser(req);
    const params = projectIdParamsSchema.safeParse(req.params);
    if (!params.success) {
      throw formatZodValidationError(params.error);
    }

    const query = listScansQuerySchema.safeParse(req.query);
    if (!query.success) {
      throw formatZodValidationError(query.error);
    }

    const result = await scanService.listProjectScans(user.id, params.data.id, query.data);
    res.status(200).json(result);
  });

  router.get('/scans/:id', authMiddleware, async (req, res) => {
    const user = getAuthenticatedUser(req);
    const params = scanIdParamsSchema.safeParse(req.params);
    if (!params.success) {
      throw formatZodValidationError(params.error);
    }

    const scan = await scanService.getScanById(user.id, params.data.id);
    const eligibility = scanService.getScanWorkflowEligibility
      ? await scanService.getScanWorkflowEligibility(user.id, params.data.id)
      : undefined;
    res.status(200).json(eligibility ? { scan, eligibility } : { scan });
  });

  router.post('/scans/:id/dispatch', authMiddleware, async (req, res) => {
    const user = getAuthenticatedUser(req);
    const params = scanIdParamsSchema.safeParse(req.params);
    if (!params.success) {
      throw formatZodValidationError(params.error);
    }

    const result = await runnerService.dispatchScan(user.id, params.data.id);
    res.status(202).json(result);
  });

  router.post('/scans/:id/reconcile', authMiddleware, async (req, res) => {
    const user = getAuthenticatedUser(req);
    const params = scanIdParamsSchema.safeParse(req.params);
    if (!params.success) {
      throw formatZodValidationError(params.error);
    }

    const result = await runnerService.reconcileAndIngestRun(user.id, params.data.id);
    res.status(200).json(result);
  });

  return router;
}
