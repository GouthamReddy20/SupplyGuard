import { Prisma, type ScanLifecycleStatus } from '@prisma/client';
import { prisma } from '../lib/prisma.js';
import { HttpError } from '../middleware/errorHandler.js';
import { defaultGitHubService, type GitHubService } from './github.service.js';
import { ACTIVE_SCAN_STATUSES } from './scanLifecycle.service.js';

export interface ScanRecord {
  readonly id: string;
  readonly projectId: string;
  readonly requestedRef: string;
  readonly resolvedCommitSha: string;
  readonly lifecycleStatus: ScanLifecycleStatus;
  readonly idempotencyKey: string | null;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
  readonly startedAt: Date | null;
  readonly completedAt: Date | null;
  readonly createdAt: Date;
}

export interface ScanDto {
  readonly id: string;
  readonly projectId: string;
  readonly requestedRef: string;
  readonly resolvedCommitSha: string;
  readonly lifecycleStatus: ScanLifecycleStatus;
  readonly idempotencyKey: string | null;
  readonly errorCode: string | null;
  readonly errorMessage: string | null;
  readonly startedAt: string | null;
  readonly completedAt: string | null;
  readonly createdAt: string;
}

export interface CreateScanResult {
  readonly scan: ScanDto;
  readonly deduplicated: boolean;
  readonly reason?: 'IDEMPOTENCY_KEY_REPLAY' | 'ACTIVE_SCAN_EXISTS';
}

export interface PaginatedScansDto {
  readonly items: readonly ScanDto[];
  readonly pagination: {
    readonly page: number;
    readonly limit: number;
    readonly total: number;
    readonly totalPages: number;
  };
}

export interface OwnedProjectSummary {
  readonly id: string;
  readonly repoOwner: string;
  readonly repoName: string;
  readonly defaultBranch: string;
}

export interface ScanRepository {
  findOwnedProject(projectId: string, ownerId: string): Promise<OwnedProjectSummary | null>;
  findByIdempotencyKey(projectId: string, idempotencyKey: string): Promise<ScanRecord | null>;
  findActiveByProjectAndSha(projectId: string, commitSha: string): Promise<ScanRecord | null>;
  createQueuedScan(data: {
    projectId: string;
    requestedRef: string;
    resolvedCommitSha: string;
    idempotencyKey: string | null;
  }): Promise<ScanRecord>;
  findManyByProject(
    projectId: string,
    skip: number,
    take: number,
    status?: ScanLifecycleStatus,
  ): Promise<ScanRecord[]>;
  countByProject(projectId: string, status?: ScanLifecycleStatus): Promise<number>;
  findByIdAndOwner(scanId: string, ownerId: string): Promise<ScanRecord | null>;
}

export interface ScanEligibilityDto {
  readonly latestJobStatus: string | null;
  readonly canDispatch: boolean;
  readonly canReconcile: boolean;
  readonly hasVerifiedGeneratedSbomArtifacts: boolean;
  readonly hasVerifiedGrypeArtifact: boolean;
  readonly generatedSbomCount: number;
  readonly importedSbomCount: number;
}

export interface ScanService {
  createScan(
    ownerId: string,
    projectId: string,
    input: { readonly ref?: string; readonly idempotencyKey: string | null },
  ): Promise<CreateScanResult>;
  listProjectScans(
    ownerId: string,
    projectId: string,
    input: { readonly page: number; readonly limit: number; readonly status?: ScanLifecycleStatus },
  ): Promise<PaginatedScansDto>;
  getScanById(ownerId: string, scanId: string): Promise<ScanDto>;
  getScanWorkflowEligibility?(ownerId: string, scanId: string): Promise<ScanEligibilityDto>;
}

export function toScanDto(record: ScanRecord): ScanDto {
  return {
    id: record.id,
    projectId: record.projectId,
    requestedRef: record.requestedRef,
    resolvedCommitSha: record.resolvedCommitSha,
    lifecycleStatus: record.lifecycleStatus,
    idempotencyKey: record.idempotencyKey,
    errorCode: record.errorCode,
    errorMessage: record.errorMessage,
    startedAt: record.startedAt ? record.startedAt.toISOString() : null,
    completedAt: record.completedAt ? record.completedAt.toISOString() : null,
    createdAt: record.createdAt.toISOString(),
  };
}

function isDatabaseConnectivityError(err: unknown): boolean {
  if (
    err instanceof Prisma.PrismaClientInitializationError ||
    err instanceof Prisma.PrismaClientRustPanicError
  ) {
    return true;
  }
  if (err instanceof Prisma.PrismaClientKnownRequestError) {
    return ['P1001', 'P1002', 'P1008', 'P1017', 'P2024'].includes(err.code);
  }
  return false;
}

function mapScanPersistenceError(err: unknown): HttpError {
  if (err instanceof HttpError) {
    return err;
  }
  if (isDatabaseConnectivityError(err)) {
    return new HttpError(503, 'DATABASE_UNAVAILABLE', 'Scan storage is temporarily unavailable.');
  }
  return new HttpError(503, 'DATABASE_UNAVAILABLE', 'Scan storage is temporarily unavailable.');
}

function isUniqueConstraintError(err: unknown): err is Prisma.PrismaClientKnownRequestError {
  return err instanceof Prisma.PrismaClientKnownRequestError && err.code === 'P2002';
}

export function createScanService(
  repo: ScanRepository,
  githubService: GitHubService = defaultGitHubService,
): ScanService {
  return {
    async createScan(ownerId, projectId, input): Promise<CreateScanResult> {
      let project: OwnedProjectSummary | null;
      try {
        project = await repo.findOwnedProject(projectId, ownerId);
      } catch (err) {
        throw mapScanPersistenceError(err);
      }

      if (!project) {
        throw new HttpError(404, 'PROJECT_NOT_FOUND', 'Project not found.');
      }

      const effectiveRef = input.ref ?? project.defaultBranch;

      // Check Idempotency-Key BEFORE calling GitHub so replays succeed even during a GitHub outage
      if (input.idempotencyKey !== null) {
        let existingByKey: ScanRecord | null;
        try {
          existingByKey = await repo.findByIdempotencyKey(project.id, input.idempotencyKey);
        } catch (err) {
          throw mapScanPersistenceError(err);
        }

        if (existingByKey) {
          if (existingByKey.requestedRef !== effectiveRef) {
            throw new HttpError(
              409,
              'IDEMPOTENCY_KEY_CONFLICT',
              'Idempotency-Key was already used with a different target ref.',
            );
          }
          return {
            scan: toScanDto(existingByKey),
            deduplicated: true,
            reason: 'IDEMPOTENCY_KEY_REPLAY',
          };
        }
      }

      const resolvedCommitSha = await githubService.resolveRefToCommitSha(
        project.repoOwner,
        project.repoName,
        effectiveRef,
      );

      try {
        const existingActive = await repo.findActiveByProjectAndSha(project.id, resolvedCommitSha);
        if (existingActive) {
          return {
            scan: toScanDto(existingActive),
            deduplicated: true,
            reason: 'ACTIVE_SCAN_EXISTS',
          };
        }

        const created = await repo.createQueuedScan({
          projectId: project.id,
          requestedRef: effectiveRef,
          resolvedCommitSha,
          idempotencyKey: input.idempotencyKey,
        });

        return {
          scan: toScanDto(created),
          deduplicated: false,
        };
      } catch (err) {
        if (isUniqueConstraintError(err)) {
          if (input.idempotencyKey !== null) {
            const raceByKey = await repo.findByIdempotencyKey(project.id, input.idempotencyKey);
            if (raceByKey) {
              if (raceByKey.requestedRef !== effectiveRef) {
                throw new HttpError(
                  409,
                  'IDEMPOTENCY_KEY_CONFLICT',
                  'Idempotency-Key was already used with a different target ref.',
                );
              }
              return {
                scan: toScanDto(raceByKey),
                deduplicated: true,
                reason: 'IDEMPOTENCY_KEY_REPLAY',
              };
            }
          }

          const raceActive = await repo.findActiveByProjectAndSha(project.id, resolvedCommitSha);
          if (raceActive) {
            return {
              scan: toScanDto(raceActive),
              deduplicated: true,
              reason: 'ACTIVE_SCAN_EXISTS',
            };
          }
        }

        throw mapScanPersistenceError(err);
      }
    },

    async listProjectScans(ownerId, projectId, input): Promise<PaginatedScansDto> {
      try {
        const project = await repo.findOwnedProject(projectId, ownerId);
        if (!project) {
          throw new HttpError(404, 'PROJECT_NOT_FOUND', 'Project not found.');
        }

        const skip = (input.page - 1) * input.limit;
        const [items, total] = await Promise.all([
          repo.findManyByProject(project.id, skip, input.limit, input.status),
          repo.countByProject(project.id, input.status),
        ]);

        const totalPages = total === 0 ? 0 : Math.ceil(total / input.limit);
        return {
          items: items.map(toScanDto),
          pagination: {
            page: input.page,
            limit: input.limit,
            total,
            totalPages,
          },
        };
      } catch (err) {
        throw mapScanPersistenceError(err);
      }
    },

    async getScanById(ownerId, scanId): Promise<ScanDto> {
      try {
        const scan = await repo.findByIdAndOwner(scanId, ownerId);
        if (!scan) {
          throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
        }
        return toScanDto(scan);
      } catch (err) {
        throw mapScanPersistenceError(err);
      }
    },
    async getScanWorkflowEligibility(ownerId, scanId): Promise<ScanEligibilityDto> {
      try {
        const scan = await prisma.scan.findFirst({
          where: { id: scanId, project: { ownerId } },
          select: {
            lifecycleStatus: true,
            scanJob: { select: { jobStatus: true } },
            artifacts: {
              where: { provenanceVerified: true },
              select: { artifactType: true },
            },
            sboms: {
              select: { origin: true },
            },
          },
        });
        if (!scan) {
          throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
        }
        const latestJobStatus = scan.scanJob?.jobStatus ?? null;
        const jobSucceeded = latestJobStatus === 'SUCCEEDED';
        const artifactTypes = new Set(scan.artifacts.map((a) => a.artifactType));
        const hasVerifiedGeneratedSbomArtifacts =
          jobSucceeded && (artifactTypes.has('SYFT_CDX') || artifactTypes.has('SYFT_SPDX'));
        const hasVerifiedGrypeArtifact = jobSucceeded && artifactTypes.has('GRYPE_JSON');
        const generatedSbomCount = scan.sboms.filter((s) => s.origin === 'GENERATED').length;
        const importedSbomCount = scan.sboms.filter((s) => s.origin === 'IMPORTED').length;

        return {
          latestJobStatus,
          canDispatch: scan.lifecycleStatus === 'QUEUED' && latestJobStatus === null,
          canReconcile: scan.lifecycleStatus === 'DISPATCHED' || scan.lifecycleStatus === 'RUNNING',
          hasVerifiedGeneratedSbomArtifacts,
          hasVerifiedGrypeArtifact,
          generatedSbomCount,
          importedSbomCount,
        };
      } catch (err) {
        throw mapScanPersistenceError(err);
      }
    },
  };
}

export const prismaScanRepository: ScanRepository = {
  findOwnedProject(projectId, ownerId) {
    return prisma.project.findFirst({
      where: { id: projectId, ownerId },
      select: { id: true, repoOwner: true, repoName: true, defaultBranch: true },
    });
  },
  findByIdempotencyKey(projectId, idempotencyKey) {
    return prisma.scan.findFirst({
      where: { projectId, idempotencyKey },
    });
  },
  findActiveByProjectAndSha(projectId, commitSha) {
    return prisma.scan.findFirst({
      where: {
        projectId,
        resolvedCommitSha: commitSha,
        lifecycleStatus: { in: [...ACTIVE_SCAN_STATUSES] },
      },
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
    });
  },
  createQueuedScan(data) {
    return prisma.scan.create({
      data: {
        projectId: data.projectId,
        requestedRef: data.requestedRef,
        resolvedCommitSha: data.resolvedCommitSha,
        lifecycleStatus: 'QUEUED',
        idempotencyKey: data.idempotencyKey,
      },
    });
  },
  findManyByProject(projectId, skip, take, status) {
    return prisma.scan.findMany({
      where: { projectId, ...(status ? { lifecycleStatus: status } : {}) },
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      skip,
      take,
    });
  },
  countByProject(projectId, status) {
    return prisma.scan.count({
      where: { projectId, ...(status ? { lifecycleStatus: status } : {}) },
    });
  },
  findByIdAndOwner(scanId, ownerId) {
    return prisma.scan.findFirst({
      where: {
        id: scanId,
        project: { ownerId },
      },
    });
  },
};

export const defaultScanService: ScanService = createScanService(prismaScanRepository);
