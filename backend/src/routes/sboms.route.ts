import { Router, type NextFunction, type Request, type Response } from 'express';
import multer, { MulterError } from 'multer';
import { HttpError } from '../middleware/errorHandler.js';
import { requireAuth } from '../middleware/requireAuth.js';
import { defaultSbomService, type SbomService } from '../services/sbom.service.js';
import { MAX_SBOM_BYTES } from '../validators/sbom.validator.js';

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

export function createSbomRouter(
  sbomService: SbomService = defaultSbomService,
  authMiddleware = requireAuth,
): Router {
  const router = Router();
  const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: MAX_SBOM_BYTES },
  }).single('file');

  const handleUpload = (req: Request, res: Response, next: NextFunction): void => {
    upload(req, res, (err: unknown) => {
      if (err instanceof MulterError && err.code === 'LIMIT_FILE_SIZE') {
        next(
          new HttpError(
            413,
            'SBOM_TOO_LARGE',
            `SBOM exceeds maximum size of ${MAX_SBOM_BYTES} bytes.`,
          ),
        );
        return;
      }
      if (err) {
        next(new HttpError(400, 'INVALID_UPLOAD', 'Invalid multipart SBOM upload.'));
        return;
      }
      next();
    });
  };

  router.post('/scans/:id/sboms/ingest-generated', authMiddleware, async (req, res) => {
    const scanId = String(req.params.id);
    assertUuid(scanId, 'scanId');
    const sboms = await sbomService.ingestGeneratedSboms(req.user!.id, scanId);
    res.status(200).json({ sboms });
  });

  router.post('/scans/:id/sboms/import', authMiddleware, handleUpload, async (req, res) => {
    const scanId = String(req.params.id);
    assertUuid(scanId, 'scanId');
    if (!req.file || !Buffer.isBuffer(req.file.buffer)) {
      throw new HttpError(400, 'INVALID_UPLOAD', 'Multipart field "file" is required.');
    }
    const sbom = await sbomService.importUserSbom(req.user!.id, scanId, req.file.buffer);
    res.status(201).json({ sbom });
  });

  router.get('/scans/:id/sboms', authMiddleware, async (req, res) => {
    const scanId = String(req.params.id);
    assertUuid(scanId, 'scanId');
    const sboms = await sbomService.listScanSboms(req.user!.id, scanId);
    res.status(200).json({ sboms });
  });

  router.get('/sboms/compare', authMiddleware, async (req, res) => {
    const leftSbomId = typeof req.query.leftSbomId === 'string' ? req.query.leftSbomId : '';
    const rightSbomId = typeof req.query.rightSbomId === 'string' ? req.query.rightSbomId : '';
    assertUuid(leftSbomId, 'leftSbomId');
    assertUuid(rightSbomId, 'rightSbomId');
    const result = await sbomService.compareSboms(req.user!.id, leftSbomId, rightSbomId, {
      page: parseOptionalInt(req.query.page),
      limit: parseOptionalInt(req.query.limit),
    });
    res.status(200).json(result);
  });

  router.get(
    '/sboms/:sbomId/components/:componentId/neighborhood',
    authMiddleware,
    async (req, res) => {
      const sbomId = String(req.params.sbomId);
      const componentId = String(req.params.componentId);
      assertUuid(sbomId, 'sbomId');
      assertUuid(componentId, 'componentId');
      const result = await sbomService.getComponentNeighborhood(req.user!.id, sbomId, componentId);
      res.status(200).json(result);
    },
  );

  router.get('/sboms/:sbomId', authMiddleware, async (req, res) => {
    const sbomId = String(req.params.sbomId);
    assertUuid(sbomId, 'sbomId');

    const rawSearch = typeof req.query.search === 'string' ? req.query.search.trim() : undefined;
    if (rawSearch && rawSearch.length > 100) {
      throw new HttpError(400, 'INVALID_FILTER', 'search must be at most 100 characters.');
    }
    const rawScope = typeof req.query.scope === 'string' ? req.query.scope : undefined;
    if (rawScope && rawScope !== 'DIRECT' && rawScope !== 'TRANSITIVE' && rawScope !== 'UNKNOWN') {
      throw new HttpError(400, 'INVALID_FILTER', `Invalid scope "${rawScope}".`);
    }

    const detail = await sbomService.getSbomDetail(req.user!.id, sbomId, {
      page: parseOptionalInt(req.query.page),
      limit: parseOptionalInt(req.query.limit),
      edgesPage: parseOptionalInt(req.query.edgesPage),
      edgesLimit: parseOptionalInt(req.query.edgesLimit),
      search: rawSearch,
      scope: rawScope as 'DIRECT' | 'TRANSITIVE' | 'UNKNOWN' | undefined,
    });
    res.status(200).json(detail);
  });

  return router;
}
