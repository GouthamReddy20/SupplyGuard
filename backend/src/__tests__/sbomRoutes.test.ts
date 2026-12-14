import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import { createApp } from '../app.js';
import type { SbomArtifactDto, SbomService } from '../services/sbom.service.js';

import { HttpError } from '../middleware/errorHandler.js';

const USER_A = {
  id: '11111111-1111-1111-1111-111111111111',
  supabaseAuthId: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
  email: 'a@example.com',
  displayName: null,
  role: 'RESEARCHER' as const,
};

const SCAN_ID = '22222222-2222-2222-2222-222222222222';
const SBOM_ID = '33333333-3333-3333-3333-333333333333';

const SAMPLE_DTO: SbomArtifactDto = {
  id: SBOM_ID,
  scanId: SCAN_ID,
  scanArtifactId: null,
  origin: 'IMPORTED',
  format: 'CYCLONEDX',
  specVersion: '1.5',
  sha256: 'a'.repeat(64),
  toolName: 'syft',
  toolVersion: '1.18.0',
  importedProvenanceStatus: 'UNVERIFIED_EXTERNAL',
  componentCount: 1,
  edgeCount: 0,
  sizeBytes: 120,
  rawMetadata: {},
  createdAt: '2026-12-11T00:00:00.000Z',
};

function makeSbomService(overrides: Partial<SbomService> = {}): SbomService {
  return {
    ingestGeneratedSboms: vi.fn(async () => [SAMPLE_DTO]),
    importUserSbom: vi.fn(async () => SAMPLE_DTO),
    listScanSboms: vi.fn(async () => [SAMPLE_DTO]),
    getSbomDetail: vi.fn(async () => ({
      sbom: SAMPLE_DTO,
      components: [],
      componentsPagination: { page: 1, limit: 50, total: 0, totalPages: 1 },
      edges: [],
      edgesPagination: { page: 1, limit: 50, total: 0, totalPages: 1 },
    })),
    getComponentNeighborhood: vi.fn(async () => ({
      sbomId: SBOM_ID,
      component: {
        id: 'c1',
        name: 'pkg',
        version: '1.0.0',
        bomRef: 'pkg',
        purl: null,
        cpe: null,
        dependencyScope: null,
      },
      isRootReferenced: false,
      hasSelfLoop: false,
      cyclesDetectedInSbom: false,
      graphComplete: true,
      unresolvedRefCount: 0,
      parents: [],
      children: [],
      parentsTruncated: false,
      childrenTruncated: false,
      totalParents: 0,
      totalChildren: 0,
    })),
    compareSboms: vi.fn(async () => ({
      comparisonKind: 'SAME_TARGET_ORDINARY_COMPARISON' as const,
      d5Compatible: false,
      sameScan: true,
      sameCommit: true,
      left: { ...SAMPLE_DTO, resolvedCommitSha: 'abc1234' },
      right: { ...SAMPLE_DTO, resolvedCommitSha: 'abc1234' },
      summary: {
        sharedCount: 0,
        addedCount: 0,
        removedCount: 0,
        versionChangedCount: 0,
        ambiguousCount: 0,
        unionCount: 0,
        divergenceRatio: 0,
      },
      items: [],
      limitations: [],
      pagination: { page: 1, limit: 50, total: 0, totalPages: 0 },
    })),
    ...overrides,
  };
}

describe('SBOM routes', () => {
  it('enforces authentication on all SBOM endpoints', async () => {
    const app = createApp({ sbomService: makeSbomService() });
    const res1 = await request(app).get(`/api/v1/scans/${SCAN_ID}/sboms`);
    const res2 = await request(app).post(`/api/v1/scans/${SCAN_ID}/sboms/ingest-generated`);
    const res3 = await request(app).post(`/api/v1/scans/${SCAN_ID}/sboms/import`);
    const res4 = await request(app).get(`/api/v1/sboms/${SBOM_ID}`);
    expect(res1.status).toBe(401);
    expect(res2.status).toBe(401);
    expect(res3.status).toBe(401);
    expect(res4.status).toBe(401);
  });

  it('imports a multipart SBOM file and returns 201 without storageKey', async () => {
    const app = createApp({
      authMiddleware: (req, _res, next) => {
        req.user = USER_A;
        next();
      },
      sbomService: makeSbomService(),
    });

    const res = await request(app)
      .post(`/api/v1/scans/${SCAN_ID}/sboms/import`)
      .attach(
        'file',
        Buffer.from(JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.5' })),
        'sbom.json',
      );

    expect(res.status).toBe(201);
    expect(res.body.sbom.id).toBe(SBOM_ID);
    expect(res.body.sbom.storageKey).toBeUndefined();
  });

  it('returns 404 when non-owner requests SBOM detail and validates pagination', async () => {
    const app = createApp({
      authMiddleware: (req, _res, next) => {
        req.user = USER_A;
        next();
      },
      sbomService: makeSbomService({
        getSbomDetail: vi.fn(async () => {
          throw new HttpError(404, 'SBOM_NOT_FOUND', 'SBOM not found.');
        }),
      }),
    });

    const res404 = await request(app).get(`/api/v1/sboms/${SBOM_ID}?page=1&limit=25`);
    expect(res404.status).toBe(404);

    const resBadPage = await request(app).get(`/api/v1/sboms/${SBOM_ID}?page=0`);
    expect(resBadPage.status).toBe(400);
  });
});
