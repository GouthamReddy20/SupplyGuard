import { createHash } from 'node:crypto';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { createSbomService } from '../services/sbom.service.js';
import type { ArtifactStorageService } from '../services/storage.service.js';

const OWNER_ID = '11111111-1111-1111-1111-111111111111';
const PROJECT_ID = '22222222-2222-2222-2222-222222222222';
const SCAN_ID = '33333333-3333-3333-3333-333333333333';
const SBOM_ID = '44444444-4444-4444-4444-444444444444';

const SAMPLE_CDX = Buffer.from(
  JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    components: [{ 'bom-ref': 'a', name: 'lodash', version: '4.17.21' }],
    dependencies: [],
  }),
);
const SAMPLE_SHA = createHash('sha256').update(SAMPLE_CDX).digest('hex');

describe('sbom.service targeted security, concurrency & pagination', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('rejects generated SBOMs with unverified provenance or SHA-256 digest mismatch', async () => {
    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue({
      id: SCAN_ID,
      projectId: PROJECT_ID,
      scanJob: { jobStatus: 'SUCCEEDED' },
      artifacts: [
        {
          id: 'art-1',
          scanId: SCAN_ID,
          artifactType: 'SYFT_CDX',
          storageBucket: 'supplyguard-artifacts',
          storageKey: 'scans/s/sbom-cyclonedx.json',
          sha256: SAMPLE_SHA,
          provenanceVerified: false,
        },
      ],
    } as never);

    const svc = createSbomService({
      uploadPrivateArtifact: vi.fn(),
      downloadPrivateArtifact: vi.fn(async () => SAMPLE_CDX),
    });

    await expect(svc.ingestGeneratedSboms(OWNER_ID, SCAN_ID)).rejects.toMatchObject({
      statusCode: 422,
      code: 'PROVENANCE_MISMATCH',
    });

    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue({
      id: SCAN_ID,
      projectId: PROJECT_ID,
      scanJob: { jobStatus: 'SUCCEEDED' },
      artifacts: [
        {
          id: 'art-1',
          scanId: SCAN_ID,
          artifactType: 'SYFT_CDX',
          storageBucket: 'supplyguard-artifacts',
          storageKey: 'scans/s/sbom-cyclonedx.json',
          sha256: '0'.repeat(64),
          provenanceVerified: true,
        },
      ],
    } as never);
    vi.spyOn(prisma.sbomArtifact, 'findUnique').mockResolvedValue(null);

    await expect(svc.ingestGeneratedSboms(OWNER_ID, SCAN_ID)).rejects.toMatchObject({
      statusCode: 422,
      code: 'DIGEST_MISMATCH',
    });
  });

  it('recovers from P2002 on concurrent identical imports and deletes only its own isolated object', async () => {
    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue({
      id: SCAN_ID,
      projectId: PROJECT_ID,
      resolvedCommitSha: 'a'.repeat(40),
      project: { repoOwner: 'expressjs', repoName: 'express' },
    } as never);

    const winningRow = {
      id: SBOM_ID,
      scanId: SCAN_ID,
      scanArtifactId: null,
      origin: 'IMPORTED',
      format: 'CYCLONEDX',
      specVersion: '1.5',
      sha256: SAMPLE_SHA,
      toolName: null,
      toolVersion: null,
      importedProvenanceStatus: 'UNVERIFIED_EXTERNAL',
      componentCount: 1,
      edgeCount: 0,
      sizeBytes: SAMPLE_CDX.length,
      rawMetadata: {},
      createdAt: new Date('2026-12-11T00:00:00Z'),
    };

    vi.spyOn(prisma.sbomArtifact, 'findUnique')
      .mockResolvedValueOnce(null)
      .mockResolvedValueOnce(winningRow as never);
    vi.spyOn(prisma, '$transaction').mockRejectedValue({ code: 'P2002' });

    const uploadedKeys: string[] = [];
    const deletedKeys: string[] = [];
    const storage: ArtifactStorageService = {
      uploadPrivateArtifact: vi.fn(),
      uploadPrivateObject: vi.fn(async (key) => {
        uploadedKeys.push(key);
        return { bucket: 'supplyguard-artifacts', key };
      }),
      deletePrivateArtifact: vi.fn(async (key) => {
        deletedKeys.push(key);
      }),
    };

    const svc = createSbomService(storage);
    const result = await svc.importUserSbom(OWNER_ID, SCAN_ID, SAMPLE_CDX);

    expect(result.id).toBe(SBOM_ID);
    expect(uploadedKeys).toHaveLength(1);
    expect(deletedKeys).toEqual(uploadedKeys);
  });

  it('preserves original database error when compensating storage cleanup fails', async () => {
    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue({
      id: SCAN_ID,
      projectId: PROJECT_ID,
      resolvedCommitSha: 'a'.repeat(40),
      project: { repoOwner: 'expressjs', repoName: 'express' },
    } as never);
    vi.spyOn(prisma.sbomArtifact, 'findUnique').mockResolvedValue(null);
    vi.spyOn(prisma, '$transaction').mockRejectedValue(new Error('DB_WRITE_FAILED'));

    const storage: ArtifactStorageService = {
      uploadPrivateArtifact: vi.fn(),
      uploadPrivateObject: vi.fn(async (key) => ({ bucket: 'supplyguard-artifacts', key })),
      deletePrivateArtifact: vi.fn(async () => {
        throw new Error('CLEANUP_FAILED');
      }),
    };

    const svc = createSbomService(storage);
    await expect(svc.importUserSbom(OWNER_ID, SCAN_ID, SAMPLE_CDX)).rejects.toThrow(
      'DB_WRITE_FAILED',
    );
  });

  it('enforces independent component/edge pagination, max limit 100, and stable ordering', async () => {
    vi.spyOn(prisma.sbomArtifact, 'findFirst').mockResolvedValue({
      id: SBOM_ID,
      scanId: SCAN_ID,
      scanArtifactId: null,
      origin: 'IMPORTED',
      format: 'CYCLONEDX',
      specVersion: '1.5',
      sha256: SAMPLE_SHA,
      toolName: null,
      toolVersion: null,
      importedProvenanceStatus: 'UNVERIFIED_EXTERNAL',
      componentCount: 1,
      edgeCount: 0,
      sizeBytes: SAMPLE_CDX.length,
      rawMetadata: {},
      createdAt: new Date('2026-12-11T00:00:00Z'),
    } as never);

    const compSpy = vi.spyOn(prisma.component, 'findMany').mockResolvedValue([]);
    vi.spyOn(prisma.component, 'count').mockResolvedValue(0);
    const edgeSpy = vi.spyOn(prisma.dependencyEdge, 'findMany').mockResolvedValue([]);
    vi.spyOn(prisma.dependencyEdge, 'count').mockResolvedValue(0);

    const svc = createSbomService();
    const res = await svc.getSbomDetail(OWNER_ID, SBOM_ID, {
      page: 2,
      limit: 500,
      edgesPage: 3,
      edgesLimit: 25,
    });

    expect(res.componentsPagination.limit).toBe(100);
    expect(res.edgesPagination).toMatchObject({ page: 3, limit: 25 });
    expect(compSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        orderBy: [{ name: 'asc' }, { id: 'asc' }],
        skip: 100,
        take: 100,
      }),
    );
    expect(edgeSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        orderBy: [{ parentBomRef: 'asc' }, { childBomRef: 'asc' }, { id: 'asc' }],
        skip: 50,
        take: 25,
      }),
    );
  });
});
