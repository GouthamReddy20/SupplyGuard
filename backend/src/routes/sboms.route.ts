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

  router.get('/sboms/:sbomId', authMiddleware, async (req, res) => {
    const sbomId = String(req.params.sbomId);
    assertUuid(sbomId, 'sbomId');
    const detail = await sbomService.getSbomDetail(req.user!.id, sbomId, {
      page: parseOptionalInt(req.query.page),
      limit: parseOptionalInt(req.query.limit),
      edgesPage: parseOptionalInt(req.query.edgesPage),
      edgesLimit: parseOptionalInt(req.query.edgesLimit),
    });
    res.status(200).json(detail);
  });

  return router;
}
