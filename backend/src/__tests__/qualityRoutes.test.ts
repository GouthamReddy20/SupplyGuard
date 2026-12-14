import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import { createApp } from '../app.js';
import { HttpError } from '../middleware/errorHandler.js';
import type { QualityAnalysisService } from '../services/qualityAnalysis.service.js';

const USER_A = {
  id: '11111111-1111-1111-1111-111111111111',
  supabaseAuthId: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
  email: 'a@example.com',
  displayName: null,
  role: 'RESEARCHER' as const,
};

const SCAN_ID = '22222222-2222-2222-2222-222222222222';
const SBOM_ID = '33333333-3333-3333-3333-333333333333';

function makeQualityService(
  overrides: Partial<QualityAnalysisService> = {},
): QualityAnalysisService {
  return {
    analyzeScanQuality: vi.fn(async () => ({
      results: [{ sbomArtifactId: SBOM_ID, status: 'SUCCEEDED' as const }],
    })),
    listScanQualityFindings: vi.fn(async () => ({
      findings: [],
      pagination: { page: 1, limit: 50, total: 0, totalPages: 1 },
    })),
    getSbomQuality: vi.fn(async () => ({
      sbomArtifactId: SBOM_ID,
      findings: [],
      pagination: { page: 1, limit: 50, total: 0, totalPages: 1 },
    })),
    ...overrides,
  };
}

describe('Quality routes', () => {
  it('enforces authentication on all quality endpoints', async () => {
    const app = createApp({ qualityService: makeQualityService() });
    expect((await request(app).post(`/api/v1/scans/${SCAN_ID}/quality/analyze`)).status).toBe(401);
    expect((await request(app).get(`/api/v1/scans/${SCAN_ID}/quality/findings`)).status).toBe(401);
    expect((await request(app).get(`/api/v1/sboms/${SBOM_ID}/quality`)).status).toBe(401);
  });

  it('validates filters/pagination and enforces ownership 404', async () => {
    const app = createApp({
      authMiddleware: (req, _res, next) => {
        req.user = USER_A;
        next();
      },
      qualityService: makeQualityService({
        listScanQualityFindings: vi.fn(async () => {
          throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
        }),
      }),
    });

    expect(
      (await request(app).get(`/api/v1/scans/${SCAN_ID}/quality/findings?dimension=BAD`)).status,
    ).toBe(400);
    expect((await request(app).get(`/api/v1/scans/${SCAN_ID}/quality/findings`)).status).toBe(404);
  });
});
