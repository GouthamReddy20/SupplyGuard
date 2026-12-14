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
import {
  buildReconciledInventory,
  compareSbomInventories,
  isD5CompatiblePair,
} from './assurance.service.js';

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

export interface SbomComparisonDto {
  readonly comparisonKind:
    | 'SAME_TARGET_D5_CONSISTENCY'
    | 'SAME_TARGET_ORDINARY_COMPARISON'
    | 'CROSS_COMMIT_INVENTORY_DIFF';
  readonly d5Compatible: boolean;
  readonly sameScan: boolean;
  readonly sameCommit: boolean;
  readonly left: SbomArtifactDto & { readonly resolvedCommitSha: string };
  readonly right: SbomArtifactDto & { readonly resolvedCommitSha: string };
  readonly summary: {
    readonly sharedCount: number;
    readonly addedCount: number;
    readonly removedCount: number;
    readonly versionChangedCount: number;
    readonly ambiguousCount: number;
    readonly unionCount: number;
    readonly divergenceRatio: number;
  };
  readonly items: ReadonlyArray<{
    readonly status: 'ADDED' | 'REMOVED' | 'VERSION_CHANGED' | 'AMBIGUOUS';
    readonly identity: string;
    readonly leftVersion: string | null;
    readonly rightVersion: string | null;
  }>;
  readonly pagination: {
    readonly page: number;
    readonly limit: number;
    readonly total: number;
    readonly totalPages: number;
  };
  readonly limitations: readonly string[];
}

export interface ComponentNeighborhoodDto {
  readonly sbomId: string;
  readonly component: {
    readonly id: string;
    readonly bomRef: string | null;
    readonly name: string;
    readonly version: string | null;
    readonly purl: string | null;
    readonly cpe: string | null;
    readonly dependencyScope: string | null;
  };
  readonly parents: ReadonlyArray<{
    readonly id: string;
    readonly bomRef: string | null;
    readonly name: string;
    readonly version: string | null;
  }>;
  readonly children: ReadonlyArray<{
    readonly id: string;
    readonly bomRef: string | null;
    readonly name: string;
    readonly version: string | null;
  }>;
  readonly totalParents: number;
  readonly totalChildren: number;
  readonly parentsTruncated: boolean;
  readonly childrenTruncated: boolean;
  readonly isRootReferenced: boolean;
  readonly hasSelfLoop: boolean;
  readonly cyclesDetectedInSbom: boolean | null;
  readonly graphComplete: boolean | null;
  readonly unresolvedRefCount: number;
}

export interface SbomService {
  ingestGeneratedSboms(ownerId: string, scanId: string): Promise<readonly SbomArtifactDto[]>;
  importUserSbom(ownerId: string, scanId: string, buffer: Buffer): Promise<SbomArtifactDto>;
  listScanSboms(ownerId: string, scanId: string): Promise<readonly SbomArtifactDto[]>;
  getSbomDetail(
    ownerId: string,
    sbomId: string,
    query: {
      page?: number;
      limit?: number;
      edgesPage?: number;
      edgesLimit?: number;
      search?: string;
      scope?: 'DIRECT' | 'TRANSITIVE' | 'UNKNOWN';
    },
  ): Promise<SbomDetailDto>;
  getComponentNeighborhood(
    ownerId: string,
    sbomId: string,
    componentId: string,
  ): Promise<ComponentNeighborhoodDto>;
  compareSboms(
    ownerId: string,
    leftSbomId: string,
    rightSbomId: string,
    query: { page?: number; limit?: number },
  ): Promise<SbomComparisonDto>;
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
      const search = query.search?.trim() || undefined;

      const compWhere: Prisma.ComponentWhereInput = {
        sbomArtifactId: sbom.id,
        ...(query.scope ? { dependencyScope: query.scope } : {}),
        ...(search
          ? {
              OR: [
                { name: { contains: search, mode: 'insensitive' } },
                { purl: { contains: search, mode: 'insensitive' } },
                { cpe: { contains: search, mode: 'insensitive' } },
              ],
            }
          : {}),
      };

      const [components, compTotal, edges, edgeTotal] = await Promise.all([
        prisma.component.findMany({
          where: compWhere,
          orderBy: [{ name: 'asc' }, { id: 'asc' }],
          skip: (page - 1) * limit,
          take: limit,
        }),
        prisma.component.count({ where: compWhere }),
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

    async getComponentNeighborhood(ownerId, sbomId, componentId) {
      const component = await prisma.component.findFirst({
        where: {
          id: componentId,
          sbomArtifactId: sbomId,
          sbomArtifact: { scan: { project: { ownerId } } },
        },
        include: {
          sbomArtifact: {
            include: {
              qualityFindings: {
                where: { dimension: 'D4_GRAPH' },
                select: { code: true },
              },
              qualityAnalysisRuns: {
                where: { status: { in: ['SUCCEEDED_WITH_FINDINGS', 'SUCCEEDED_ZERO_FINDINGS'] } },
                orderBy: [{ finishedAt: 'desc' }, { id: 'desc' }],
                take: 1,
              },
            },
          },
        },
      });
      if (!component) {
        throw new HttpError(404, 'COMPONENT_NOT_FOUND', 'Component not found in specified SBOM.');
      }

      const MAX_NEIGHBORS = 25;
      const [parentEdges, totalParents, childEdges, totalChildren, selfLoopCount] =
        await Promise.all([
          prisma.dependencyEdge.findMany({
            where: { sbomArtifactId: sbomId, childComponentId: componentId },
            orderBy: [{ parentBomRef: 'asc' }, { id: 'asc' }],
            take: MAX_NEIGHBORS,
            include: {
              parentComponent: { select: { id: true, bomRef: true, name: true, version: true } },
            },
          }),
          prisma.dependencyEdge.count({
            where: { sbomArtifactId: sbomId, childComponentId: componentId },
          }),
          prisma.dependencyEdge.findMany({
            where: { sbomArtifactId: sbomId, parentComponentId: componentId },
            orderBy: [{ childBomRef: 'asc' }, { id: 'asc' }],
            take: MAX_NEIGHBORS,
            include: {
              childComponent: { select: { id: true, bomRef: true, name: true, version: true } },
            },
          }),
          prisma.dependencyEdge.count({
            where: { sbomArtifactId: sbomId, parentComponentId: componentId },
          }),
          prisma.dependencyEdge.count({
            where: {
              sbomArtifactId: sbomId,
              parentComponentId: componentId,
              childComponentId: componentId,
            },
          }),
        ]);

      const meta = (component.sbomArtifact.rawMetadata ?? {}) as Record<string, unknown>;
      const rootDeps = Array.isArray(meta.rootDependencies) ? meta.rootDependencies : [];
      const isRootReferenced = Boolean(
        component.bomRef &&
        rootDeps.some(
          (r) =>
            r &&
            typeof r === 'object' &&
            Array.isArray((r as Record<string, unknown>).dependsOn) &&
            ((r as Record<string, unknown>).dependsOn as unknown[]).includes(component.bomRef),
        ),
      );
      const unresolvedRefCount = Array.isArray(meta.unresolvedDependencies)
        ? meta.unresolvedDependencies.length
        : 0;
      const hasQualityRun = component.sbomArtifact.qualityAnalysisRuns.length > 0;
      const d4Codes = new Set(component.sbomArtifact.qualityFindings.map((f) => f.code));
      const cyclesDetectedInSbom = hasQualityRun ? d4Codes.has('D4_CYCLE_DETECTED') : null;
      const depEv =
        meta.dependencyEvidence && typeof meta.dependencyEvidence === 'object'
          ? (meta.dependencyEvidence as Record<string, unknown>)
          : null;
      const graphComplete = hasQualityRun
        ? depEv?.status !== 'ABSENT' && depEv?.status !== 'UNSUPPORTED_OR_AMBIGUOUS'
        : null;

      return {
        sbomId,
        component: {
          id: component.id,
          bomRef: component.bomRef,
          name: component.name,
          version: component.version,
          purl: component.purl,
          cpe: component.cpe,
          dependencyScope: component.dependencyScope,
        },
        parents: parentEdges.map((e) => e.parentComponent),
        children: childEdges.map((e) => e.childComponent),
        totalParents,
        totalChildren,
        parentsTruncated: totalParents > MAX_NEIGHBORS,
        childrenTruncated: totalChildren > MAX_NEIGHBORS,
        isRootReferenced,
        hasSelfLoop: selfLoopCount > 0,
        cyclesDetectedInSbom,
        graphComplete,
        unresolvedRefCount,
      };
    },

    async compareSboms(ownerId, leftSbomId, rightSbomId, query) {
      if (leftSbomId === rightSbomId) {
        throw new HttpError(400, 'INVALID_COMPARISON', 'Cannot compare an SBOM with itself.');
      }

      const [left, right] = await Promise.all([
        prisma.sbomArtifact.findFirst({
          where: { id: leftSbomId, scan: { project: { ownerId } } },
          include: {
            scan: { select: { id: true, projectId: true, resolvedCommitSha: true } },
            scanArtifact: { select: { provenanceVerified: true } },
            components: {
              orderBy: { id: 'asc' },
              select: { id: true, name: true, version: true, purl: true, cpe: true, bomRef: true },
            },
          },
        }),
        prisma.sbomArtifact.findFirst({
          where: { id: rightSbomId, scan: { project: { ownerId } } },
          include: {
            scan: { select: { id: true, projectId: true, resolvedCommitSha: true } },
            scanArtifact: { select: { provenanceVerified: true } },
            components: {
              orderBy: { id: 'asc' },
              select: { id: true, name: true, version: true, purl: true, cpe: true, bomRef: true },
            },
          },
        }),
      ]);

      if (!left || !right) {
        throw new HttpError(404, 'SBOM_NOT_FOUND', 'SBOM not found.');
      }
      if (left.scan.projectId !== right.scan.projectId) {
        throw new HttpError(
          404,
          'CROSS_PROJECT_COMPARISON_FORBIDDEN',
          'SBOMs must belong to the same owned project.',
        );
      }
      if (left.components.length > 25_000 || right.components.length > 25_000) {
        throw new HttpError(
          422,
          'GRAPH_LIMIT_EXCEEDED',
          'SBOM inventory exceeds maximum 25,000-component comparison limit.',
        );
      }

      const extractRoot = (raw: unknown): string | null => {
        if (!raw || typeof raw !== 'object') return null;
        const rc = (raw as Record<string, unknown>).rootComponent;
        if (!rc || typeof rc !== 'object') return null;
        const ref = (rc as Record<string, unknown>)['bom-ref'];
        return typeof ref === 'string' ? ref : null;
      };

      const leftRec = buildReconciledInventory(left.components, extractRoot(left.rawMetadata));
      const rightRec = buildReconciledInventory(right.components, extractRoot(right.rawMetadata));
      const d5Pair = compareSbomInventories(left.id, right.id, leftRec, rightRec);

      const sameScan = left.scan.id === right.scan.id;
      const sameCommit = left.scan.resolvedCommitSha === right.scan.resolvedCommitSha;
      const extractScope = (raw: unknown): string | null => {
        if (!raw || typeof raw !== 'object') return null;
        const r = raw as Record<string, unknown>;
        if (typeof r.targetScope === 'string' && r.targetScope.trim()) return r.targetScope.trim();
        if (typeof r.subPath === 'string' && r.subPath.trim()) return r.subPath.trim();
        return null;
      };
      const leftScope = extractScope(left.rawMetadata);
      const rightScope = extractScope(right.rawMetadata);
      const scopeCompatible = leftScope === null || rightScope === null || leftScope === rightScope;
      const leftGenProvenanceOk =
        left.origin !== 'GENERATED' || (left.scanArtifact?.provenanceVerified ?? true);
      const rightGenProvenanceOk =
        right.origin !== 'GENERATED' || (right.scanArtifact?.provenanceVerified ?? true);

      const d5Compatible =
        sameScan &&
        scopeCompatible &&
        leftGenProvenanceOk &&
        rightGenProvenanceOk &&
        isD5CompatiblePair(left, right);

      const comparisonKind = d5Compatible
        ? 'SAME_TARGET_D5_CONSISTENCY'
        : sameCommit
          ? 'SAME_TARGET_ORDINARY_COMPARISON'
          : 'CROSS_COMMIT_INVENTORY_DIFF';

      const leftByName = new Map<string, Array<{ version: string | null; label: string }>>();
      const rightByName = new Map<string, Array<{ version: string | null; label: string }>>();
      for (const c of left.components) {
        const k = c.name.toLowerCase();
        const arr = leftByName.get(k) ?? [];
        arr.push({ version: c.version, label: c.purl ?? c.cpe ?? c.name });
        leftByName.set(k, arr);
      }
      for (const c of right.components) {
        const k = c.name.toLowerCase();
        const arr = rightByName.get(k) ?? [];
        arr.push({ version: c.version, label: c.purl ?? c.cpe ?? c.name });
        rightByName.set(k, arr);
      }

      const items: Array<{
        status: 'ADDED' | 'REMOVED' | 'VERSION_CHANGED' | 'AMBIGUOUS';
        identity: string;
        leftVersion: string | null;
        rightVersion: string | null;
      }> = [];
      let versionChangedCount = 0;

      for (const [nameKey, lArr] of leftByName.entries()) {
        const rArr = rightByName.get(nameKey);
        if (!rArr) {
          for (const l of lArr) {
            items.push({
              status: 'REMOVED',
              identity: l.label,
              leftVersion: l.version,
              rightVersion: null,
            });
          }
          continue;
        }
        if (lArr.length === 1 && rArr.length === 1) {
          if (lArr[0]!.version !== rArr[0]!.version) {
            versionChangedCount += 1;
            items.push({
              status: 'VERSION_CHANGED',
              identity: lArr[0]!.label,
              leftVersion: lArr[0]!.version,
              rightVersion: rArr[0]!.version,
            });
          }
        } else if (lArr.length > 1 || rArr.length > 1) {
          items.push({
            status: 'AMBIGUOUS',
            identity: nameKey,
            leftVersion: null,
            rightVersion: null,
          });
        }
      }
      for (const [nameKey, rArr] of rightByName.entries()) {
        if (!leftByName.has(nameKey)) {
          for (const r of rArr) {
            items.push({
              status: 'ADDED',
              identity: r.label,
              leftVersion: null,
              rightVersion: r.version,
            });
          }
        }
      }

      items.sort((a, b) => a.identity.localeCompare(b.identity));
      const page = Math.max(1, Math.floor(query.page ?? 1));
      const limit = Math.min(100, Math.max(1, Math.floor(query.limit ?? 50)));
      const total = items.length;
      const paged = items.slice((page - 1) * limit, page * limit);

      const sharedCount = Math.max(0, d5Pair.unionCount - d5Pair.symmetricDiffCount);
      const limitations: string[] = [];
      if (!d5Compatible) {
        limitations.push(
          sameCommit
            ? 'SBOM origins/provenance do not meet D5 consistency compatibility; presented as ordinary inventory comparison.'
            : 'SBOMs target different commits; inventory differences reflect commit evolution rather than D5 consistency defects.',
        );
      }

      return {
        comparisonKind,
        d5Compatible,
        sameScan,
        sameCommit,
        left: { ...toSbomDto(left), resolvedCommitSha: left.scan.resolvedCommitSha },
        right: { ...toSbomDto(right), resolvedCommitSha: right.scan.resolvedCommitSha },
        summary: {
          sharedCount,
          addedCount: items.filter((i) => i.status === 'ADDED').length,
          removedCount: items.filter((i) => i.status === 'REMOVED').length,
          versionChangedCount,
          ambiguousCount: d5Pair.ambiguousCount,
          unionCount: d5Pair.unionCount,
          divergenceRatio: d5Pair.divergenceRatio,
        },
        items: paged,
        pagination: { page, limit, total, totalPages: Math.max(1, Math.ceil(total / limit)) },
        limitations,
      };
    },
  };
}

export const defaultSbomService: SbomService = createSbomService();
