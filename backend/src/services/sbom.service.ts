import { createHash, randomUUID } from 'node:crypto';
import type {
  ArtifactType,
  ImportedProvenanceStatus,
  Prisma,
  SbomFormat,
  SbomOrigin,
} from '@prisma/client';
import { env } from '../config/env.js';
import { prisma } from '../lib/prisma.js';
import { HttpError } from '../middleware/errorHandler.js';
import {
  evaluateImportedProvenance,
  parseAndValidateSbomBuffer,
  type ParsedSbomDocument,
} from '../validators/sbom.validator.js';
import { defaultArtifactStorage, type ArtifactStorageService } from './storage.service.js';

export interface SbomArtifactDto {
  readonly id: string;
  readonly scanId: string;
  readonly scanArtifactId: string | null;
  readonly origin: SbomOrigin;
  readonly format: SbomFormat;
  readonly specVersion: string;
  readonly sha256: string;
  readonly toolName: string | null;
  readonly toolVersion: string | null;
  readonly importedProvenanceStatus: ImportedProvenanceStatus | null;
  readonly componentCount: number;
  readonly edgeCount: number;
  readonly sizeBytes: number;
  readonly rawMetadata: unknown;
  readonly createdAt: string;
}

export interface ComponentDto {
  readonly id: string;
  readonly bomRef: string | null;
  readonly name: string;
  readonly version: string | null;
  readonly purl: string | null;
  readonly cpe: string | null;
  readonly licenseDeclared: string | null;
  readonly licenseConcluded: string | null;
  readonly licenseRaw: unknown;
  readonly supplier: string | null;
  readonly hasHashes: boolean;
  readonly dependencyScope: string | null;
}

export interface DependencyEdgeDto {
  readonly id: string;
  readonly parentComponentId: string;
  readonly childComponentId: string;
  readonly parentBomRef: string;
  readonly childBomRef: string;
}

export interface PaginationMeta {
  readonly page: number;
  readonly limit: number;
  readonly total: number;
  readonly totalPages: number;
}

export interface SbomDetailDto {
  readonly sbom: SbomArtifactDto;
  readonly components: readonly ComponentDto[];
  readonly componentsPagination: PaginationMeta;
  readonly edges: readonly DependencyEdgeDto[];
  readonly edgesPagination: PaginationMeta;
}

function toSbomDto(row: {
  id: string;
  scanId: string;
  scanArtifactId: string | null;
  origin: SbomOrigin;
  format: SbomFormat;
  specVersion: string;
  sha256: string;
  toolName: string | null;
  toolVersion: string | null;
  importedProvenanceStatus: ImportedProvenanceStatus | null;
  componentCount: number;
  edgeCount: number;
  sizeBytes: number;
  rawMetadata: unknown;
  createdAt: Date;
}): SbomArtifactDto {
  return {
    id: row.id,
    scanId: row.scanId,
    scanArtifactId: row.scanArtifactId,
    origin: row.origin,
    format: row.format,
    specVersion: row.specVersion,
    sha256: row.sha256,
    toolName: row.toolName,
    toolVersion: row.toolVersion,
    importedProvenanceStatus: row.importedProvenanceStatus,
    componentCount: row.componentCount,
    edgeCount: row.edgeCount,
    sizeBytes: row.sizeBytes,
    rawMetadata: row.rawMetadata,
    createdAt: row.createdAt.toISOString(),
  };
}

function isP2002(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    'code' in err &&
    (err as { code?: unknown }).code === 'P2002'
  );
}

async function persistNormalizedSbom(params: {
  scanId: string;
  scanArtifactId: string | null;
  origin: SbomOrigin;
  importedProvenanceStatus: ImportedProvenanceStatus | null;
  storageBucket: string;
  storageKey: string;
  parsed: ParsedSbomDocument;
}): Promise<SbomArtifactDto> {
  const sbomId = randomUUID();
  const componentRows = params.parsed.components.map((c) => ({
    id: randomUUID(),
    sbomArtifactId: sbomId,
    bomRef: c.bomRef,
    name: c.name,
    version: c.version,
    purl: c.purl,
    cpe: c.cpe,
    licenseDeclared: c.licenseDeclared,
    licenseConcluded: c.licenseConcluded,
    licenseRaw: (c.licenseRaw ?? undefined) as Prisma.InputJsonValue | undefined,
    supplier: c.supplier,
    hasHashes: c.hasHashes,
    dependencyScope: c.dependencyScope,
  }));

  const bomRefToId = new Map<string, string>();
  for (const row of componentRows) {
    if (row.bomRef && !bomRefToId.has(row.bomRef)) {
      bomRefToId.set(row.bomRef, row.id);
    }
  }

  const edgeRows = params.parsed.edges
    .map((e) => {
      const parentComponentId = bomRefToId.get(e.parentBomRef);
      const childComponentId = bomRefToId.get(e.childBomRef);
      if (!parentComponentId || !childComponentId) return null;
      return {
        id: randomUUID(),
        sbomArtifactId: sbomId,
        parentComponentId,
        childComponentId,
        parentBomRef: e.parentBomRef,
        childBomRef: e.childBomRef,
      };
    })
    .filter((e): e is NonNullable<typeof e> => e !== null);

  const created = await prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${'phase9:ASSURANCE:' + params.scanId}))`;

    const sbom = await tx.sbomArtifact.create({
      data: {
        id: sbomId,
        scanId: params.scanId,
        scanArtifactId: params.scanArtifactId,
        origin: params.origin,
        format: params.parsed.format,
        specVersion: params.parsed.specVersion,
        sha256: params.parsed.sha256,
        toolName: params.parsed.toolName,
        toolVersion: params.parsed.toolVersion,
        importedProvenanceStatus: params.importedProvenanceStatus,
        rawMetadata: params.parsed.rawMetadata as Prisma.InputJsonValue,
        componentCount: componentRows.length,
        edgeCount: edgeRows.length,
        storageBucket: params.storageBucket,
        storageKey: params.storageKey,
        sizeBytes: params.parsed.sizeBytes,
      },
    });

    if (componentRows.length > 0) {
      await tx.component.createMany({ data: componentRows });
    }
    if (edgeRows.length > 0) {
      await tx.dependencyEdge.createMany({ data: edgeRows });
    }
    return sbom;
  });

  return toSbomDto(created);
}

export interface SbomService {
  ingestGeneratedSboms(ownerId: string, scanId: string): Promise<readonly SbomArtifactDto[]>;
  importUserSbom(ownerId: string, scanId: string, buffer: Buffer): Promise<SbomArtifactDto>;
  listScanSboms(ownerId: string, scanId: string): Promise<readonly SbomArtifactDto[]>;
  getSbomDetail(
    ownerId: string,
    sbomId: string,
    query: { page?: number; limit?: number; edgesPage?: number; edgesLimit?: number },
  ): Promise<SbomDetailDto>;
}

export function createSbomService(
  storage: ArtifactStorageService = defaultArtifactStorage,
): SbomService {
  return {
    async ingestGeneratedSboms(ownerId, scanId) {
      const scan = await prisma.scan.findFirst({
        where: { id: scanId, project: { ownerId } },
        include: {
          scanJob: true,
          artifacts: {
            where: {
              artifactType: { in: ['SYFT_CDX', 'SYFT_SPDX'] as ArtifactType[] },
            },
          },
        },
      });
      if (!scan) {
        throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
      }
      if (!scan.scanJob || scan.scanJob.jobStatus !== 'SUCCEEDED') {
        throw new HttpError(
          409,
          'SCAN_JOB_NOT_SUCCEEDED',
          'Runner job must reach SUCCEEDED before ingesting generated SBOMs.',
        );
      }

      const results: SbomArtifactDto[] = [];
      for (const artifact of scan.artifacts) {
        if (artifact.scanId !== scan.id || !artifact.provenanceVerified) {
          throw new HttpError(
            422,
            'PROVENANCE_MISMATCH',
            'Generated SBOM artifact failed same-scan or provenance verification.',
          );
        }

        const expectedFormat: SbomFormat =
          artifact.artifactType === 'SYFT_CDX' ? 'CYCLONEDX' : 'SPDX';
        const existing = await prisma.sbomArtifact.findUnique({
          where: {
            scanId_origin_format_sha256: {
              scanId: scan.id,
              origin: 'GENERATED',
              format: expectedFormat,
              sha256: artifact.sha256,
            },
          },
        });
        if (existing) {
          results.push(toSbomDto(existing));
          continue;
        }

        if (!storage.downloadPrivateArtifact) {
          throw new HttpError(503, 'STORAGE_NOT_CONFIGURED', 'Storage download not configured.');
        }
        const rawBytes = await storage.downloadPrivateArtifact(artifact.storageKey);
        const actualSha = createHash('sha256').update(rawBytes).digest('hex');
        if (actualSha !== artifact.sha256) {
          throw new HttpError(
            422,
            'DIGEST_MISMATCH',
            'Downloaded generated SBOM digest does not match ScanArtifact sha256.',
          );
        }

        const parsed = parseAndValidateSbomBuffer(rawBytes);
        try {
          const dto = await persistNormalizedSbom({
            scanId: scan.id,
            scanArtifactId: artifact.id,
            origin: 'GENERATED',
            importedProvenanceStatus: null,
            storageBucket: artifact.storageBucket,
            storageKey: artifact.storageKey,
            parsed,
          });
          results.push(dto);
        } catch (err) {
          if (isP2002(err)) {
            const winner = await prisma.sbomArtifact.findUnique({
              where: {
                scanId_origin_format_sha256: {
                  scanId: scan.id,
                  origin: 'GENERATED',
                  format: parsed.format,
                  sha256: parsed.sha256,
                },
              },
            });
            if (winner) {
              results.push(toSbomDto(winner));
              continue;
            }
          }
          throw err;
        }
      }

      return results;
    },

    async importUserSbom(ownerId, scanId, buffer) {
      const scan = await prisma.scan.findFirst({
        where: { id: scanId, project: { ownerId } },
        include: { project: true },
      });
      if (!scan) {
        throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
      }

      const parsed = parseAndValidateSbomBuffer(buffer);
      const existing = await prisma.sbomArtifact.findUnique({
        where: {
          scanId_origin_format_sha256: {
            scanId: scan.id,
            origin: 'IMPORTED',
            format: parsed.format,
            sha256: parsed.sha256,
          },
        },
      });
      if (existing) {
        return toSbomDto(existing);
      }

      const provenanceStatus = evaluateImportedProvenance(
        parsed,
        `${scan.project.repoOwner}/${scan.project.repoName}`,
        scan.resolvedCommitSha,
      );

      if (!storage.uploadPrivateObject) {
        throw new HttpError(503, 'STORAGE_NOT_CONFIGURED', 'Storage upload not configured.');
      }

      // Isolated per-attempt storage key prevents concurrent cleanup races
      const attemptKey = `projects/${scan.projectId}/scans/${scan.id}/IMPORTED/${parsed.format.toLowerCase()}/${parsed.sha256}-${randomUUID()}.json`;
      const uploaded = await storage.uploadPrivateObject(attemptKey, buffer, 'application/json');

      try {
        return await persistNormalizedSbom({
          scanId: scan.id,
          scanArtifactId: null,
          origin: 'IMPORTED',
          importedProvenanceStatus: provenanceStatus,
          storageBucket: uploaded.bucket || env.supabaseArtifactsBucket,
          storageKey: uploaded.key,
          parsed,
        });
      } catch (err) {
        if (storage.deletePrivateArtifact) {
          try {
            await storage.deletePrivateArtifact(uploaded.key);
          } catch (cleanupErr) {
            console.error('Compensating storage cleanup failed:', cleanupErr);
          }
        }
        if (isP2002(err)) {
          const winner = await prisma.sbomArtifact.findUnique({
            where: {
              scanId_origin_format_sha256: {
                scanId: scan.id,
                origin: 'IMPORTED',
                format: parsed.format,
                sha256: parsed.sha256,
              },
            },
          });
          if (winner) {
            return toSbomDto(winner);
          }
        }
        throw err;
      }
    },

    async listScanSboms(ownerId, scanId) {
      const scan = await prisma.scan.findFirst({
        where: { id: scanId, project: { ownerId } },
        select: { id: true },
      });
      if (!scan) {
        throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
      }
      const rows = await prisma.sbomArtifact.findMany({
        where: { scanId: scan.id },
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      });
      return rows.map(toSbomDto);
    },

    async getSbomDetail(ownerId, sbomId, query) {
      const sbom = await prisma.sbomArtifact.findFirst({
        where: { id: sbomId, scan: { project: { ownerId } } },
      });
      if (!sbom) {
        throw new HttpError(404, 'SBOM_NOT_FOUND', 'SBOM not found.');
      }

      const page = Math.max(1, Math.floor(query.page ?? 1));
      const limit = Math.min(100, Math.max(1, Math.floor(query.limit ?? 50)));
      const edgesPage = Math.max(1, Math.floor(query.edgesPage ?? 1));
      const edgesLimit = Math.min(100, Math.max(1, Math.floor(query.edgesLimit ?? 50)));

      const [components, compTotal, edges, edgeTotal] = await Promise.all([
        prisma.component.findMany({
          where: { sbomArtifactId: sbom.id },
          orderBy: [{ name: 'asc' }, { id: 'asc' }],
          skip: (page - 1) * limit,
          take: limit,
        }),
        prisma.component.count({ where: { sbomArtifactId: sbom.id } }),
        prisma.dependencyEdge.findMany({
          where: { sbomArtifactId: sbom.id },
          orderBy: [{ parentBomRef: 'asc' }, { childBomRef: 'asc' }, { id: 'asc' }],
          skip: (edgesPage - 1) * edgesLimit,
          take: edgesLimit,
        }),
        prisma.dependencyEdge.count({ where: { sbomArtifactId: sbom.id } }),
      ]);

      return {
        sbom: toSbomDto(sbom),
        components: components.map((c) => ({
          id: c.id,
          bomRef: c.bomRef,
          name: c.name,
          version: c.version,
          purl: c.purl,
          cpe: c.cpe,
          licenseDeclared: c.licenseDeclared,
          licenseConcluded: c.licenseConcluded,
          licenseRaw: c.licenseRaw,
          supplier: c.supplier,
          hasHashes: c.hasHashes,
          dependencyScope: c.dependencyScope,
        })),
        componentsPagination: {
          page,
          limit,
          total: compTotal,
          totalPages: Math.max(1, Math.ceil(compTotal / limit)),
        },
        edges: edges.map((e) => ({
          id: e.id,
          parentComponentId: e.parentComponentId,
          childComponentId: e.childComponentId,
          parentBomRef: e.parentBomRef,
          childBomRef: e.childBomRef,
        })),
        edgesPagination: {
          page: edgesPage,
          limit: edgesLimit,
          total: edgeTotal,
          totalPages: Math.max(1, Math.ceil(edgeTotal / edgesLimit)),
        },
      };
    },
  };
}

export const defaultSbomService: SbomService = createSbomService();
