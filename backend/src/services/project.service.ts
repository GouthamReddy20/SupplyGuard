import { Prisma } from '@prisma/client';
import { prisma } from '../lib/prisma.js';
import { HttpError } from '../middleware/errorHandler.js';
import { parseAndNormalizeGitHubRepoUrl } from '../validators/githubUrl.js';
import { defaultGitHubService, type GitHubService } from './github.service.js';

export interface ProjectRecord {
  readonly id: string;
  readonly ownerId: string;
  readonly defaultPolicyId: string | null;
  readonly name: string;
  readonly repoOwner: string;
  readonly repoName: string;
  readonly repoUrl: string;
  readonly defaultBranch: string;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface ProjectDto {
  readonly id: string;
  readonly name: string;
  readonly repoOwner: string;
  readonly repoName: string;
  readonly repoUrl: string;
  readonly defaultBranch: string;
  readonly defaultPolicyId: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface PaginatedProjectsDto {
  readonly items: readonly ProjectDto[];
  readonly pagination: {
    readonly page: number;
    readonly limit: number;
    readonly total: number;
    readonly totalPages: number;
  };
}

export interface CreateProjectInput {
  readonly repoUrl: string;
  readonly name?: string;
  readonly defaultBranch?: string;
  readonly defaultPolicyId?: string;
}

export interface ListProjectsInput {
  readonly page: number;
  readonly limit: number;
}

export interface ProjectRepository {
  create(data: {
    ownerId: string;
    defaultPolicyId: string | null;
    name: string;
    repoOwner: string;
    repoName: string;
    repoUrl: string;
    defaultBranch: string;
  }): Promise<ProjectRecord>;
  findManyByOwner(ownerId: string, skip: number, take: number): Promise<ProjectRecord[]>;
  countByOwner(ownerId: string): Promise<number>;
  findFirstByIdAndOwner(id: string, ownerId: string): Promise<ProjectRecord | null>;
  deleteByIdAndOwner(id: string, ownerId: string): Promise<{ count: number }>;
  findPolicyById(id: string): Promise<{ id: string } | null>;
  findPolicyByVersion(version: string): Promise<{ id: string } | null>;
}

export interface ProjectService {
  createProject(ownerId: string, input: CreateProjectInput): Promise<ProjectDto>;
  listProjects(ownerId: string, input: ListProjectsInput): Promise<PaginatedProjectsDto>;
  getProjectById(ownerId: string, projectId: string): Promise<ProjectDto>;
  deleteProject(ownerId: string, projectId: string): Promise<void>;
}

const DEFAULT_POLICY_VERSION = 'policy_v1';
const EXPECTED_UNIQUE_CONSTRAINT = 'Project_ownerId_repoOwner_repoName_key';
const EXPECTED_UNIQUE_FIELDS = ['ownerId', 'repoOwner', 'repoName'] as const;
const EXPECTED_DEFAULT_POLICY_FK_CONSTRAINT = 'Project_defaultPolicyId_fkey';
const EXPECTED_DEFAULT_POLICY_FK_FIELD_NAMES = new Set([
  EXPECTED_DEFAULT_POLICY_FK_CONSTRAINT,
  'defaultPolicyId',
]);

export function toProjectDto(record: ProjectRecord): ProjectDto {
  return {
    id: record.id,
    name: record.name,
    repoOwner: record.repoOwner,
    repoName: record.repoName,
    repoUrl: record.repoUrl,
    defaultBranch: record.defaultBranch,
    defaultPolicyId: record.defaultPolicyId,
    createdAt: record.createdAt.toISOString(),
    updatedAt: record.updatedAt.toISOString(),
  };
}

function isProjectUniqueRepoConflict(err: Prisma.PrismaClientKnownRequestError): boolean {
  if (err.code !== 'P2002') {
    return false;
  }
  const target = err.meta?.target;
  if (typeof target === 'string') {
    return target === EXPECTED_UNIQUE_CONSTRAINT;
  }
  if (Array.isArray(target) && target.length === EXPECTED_UNIQUE_FIELDS.length) {
    const distinctFields = new Set(target);
    return (
      distinctFields.size === EXPECTED_UNIQUE_FIELDS.length &&
      EXPECTED_UNIQUE_FIELDS.every((field) => distinctFields.has(field))
    );
  }
  return false;
}

function isDefaultPolicyForeignKeyError(err: Prisma.PrismaClientKnownRequestError): boolean {
  if (err.code !== 'P2003') {
    return false;
  }
  const fieldName = err.meta?.field_name;
  const constraint = err.meta?.constraint;
  if (typeof fieldName === 'string' && EXPECTED_DEFAULT_POLICY_FK_FIELD_NAMES.has(fieldName)) {
    return true;
  }
  if (typeof constraint === 'string' && constraint === EXPECTED_DEFAULT_POLICY_FK_CONSTRAINT) {
    return true;
  }
  return false;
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

function mapPersistenceError(err: unknown): HttpError {
  if (err instanceof HttpError) {
    return err;
  }

  if (err instanceof Prisma.PrismaClientKnownRequestError) {
    if (err.code === 'P2002') {
      if (isProjectUniqueRepoConflict(err)) {
        return new HttpError(
          409,
          'PROJECT_ALREADY_EXISTS',
          'This repository is already registered for your account.',
        );
      }
      return new HttpError(
        500,
        'INTERNAL_SERVER_ERROR',
        'Failed to persist project due to an unexpected uniqueness conflict.',
      );
    }

    if (err.code === 'P2003') {
      if (isDefaultPolicyForeignKeyError(err)) {
        return new HttpError(400, 'VALIDATION_ERROR', 'Specified defaultPolicyId does not exist.', [
          { field: 'defaultPolicyId', issue: 'Policy not found.' },
        ]);
      }
      return new HttpError(
        500,
        'INTERNAL_SERVER_ERROR',
        'Failed to persist project due to an unexpected reference constraint.',
      );
    }

    if (isDatabaseConnectivityError(err)) {
      return new HttpError(
        503,
        'DATABASE_UNAVAILABLE',
        'Project storage is temporarily unavailable.',
      );
    }

    return new HttpError(500, 'INTERNAL_SERVER_ERROR', 'Unexpected project persistence error.');
  }

  return new HttpError(503, 'DATABASE_UNAVAILABLE', 'Project storage is temporarily unavailable.');
}

export function createProjectService(
  repo: ProjectRepository,
  githubService: GitHubService = defaultGitHubService,
): ProjectService {
  return {
    async createProject(ownerId: string, input: CreateProjectInput): Promise<ProjectDto> {
      const normalized = parseAndNormalizeGitHubRepoUrl(input.repoUrl);
      const repoMeta = await githubService.verifyPublicRepository(
        normalized.repoOwner,
        normalized.repoName,
      );
      const name = input.name ?? `${normalized.repoOwner}/${normalized.repoName}`;
      const defaultBranch = input.defaultBranch ?? repoMeta.defaultBranch ?? 'main';

      let resolvedPolicyId: string | null;
      try {
        if (input.defaultPolicyId !== undefined) {
          const policy = await repo.findPolicyById(input.defaultPolicyId);
          if (!policy) {
            throw new HttpError(
              400,
              'VALIDATION_ERROR',
              'Specified defaultPolicyId does not exist.',
              [{ field: 'defaultPolicyId', issue: 'Policy not found.' }],
            );
          }
          resolvedPolicyId = policy.id;
        } else {
          const defaultPolicy = await repo.findPolicyByVersion(DEFAULT_POLICY_VERSION);
          resolvedPolicyId = defaultPolicy ? defaultPolicy.id : null;
        }

        const created = await repo.create({
          ownerId,
          defaultPolicyId: resolvedPolicyId,
          name,
          repoOwner: normalized.repoOwner,
          repoName: normalized.repoName,
          repoUrl: normalized.repoUrl,
          defaultBranch,
        });
        return toProjectDto(created);
      } catch (err) {
        throw mapPersistenceError(err);
      }
    },

    async listProjects(ownerId: string, input: ListProjectsInput): Promise<PaginatedProjectsDto> {
      const skip = (input.page - 1) * input.limit;
      try {
        const [items, total] = await Promise.all([
          repo.findManyByOwner(ownerId, skip, input.limit),
          repo.countByOwner(ownerId),
        ]);
        const totalPages = total === 0 ? 0 : Math.ceil(total / input.limit);
        return {
          items: items.map(toProjectDto),
          pagination: {
            page: input.page,
            limit: input.limit,
            total,
            totalPages,
          },
        };
      } catch (err) {
        throw mapPersistenceError(err);
      }
    },

    async getProjectById(ownerId: string, projectId: string): Promise<ProjectDto> {
      try {
        const found = await repo.findFirstByIdAndOwner(projectId, ownerId);
        if (!found) {
          throw new HttpError(404, 'PROJECT_NOT_FOUND', 'Project not found.');
        }
        return toProjectDto(found);
      } catch (err) {
        throw mapPersistenceError(err);
      }
    },

    async deleteProject(ownerId: string, projectId: string): Promise<void> {
      try {
        const result = await repo.deleteByIdAndOwner(projectId, ownerId);
        if (result.count === 0) {
          throw new HttpError(404, 'PROJECT_NOT_FOUND', 'Project not found.');
        }
      } catch (err) {
        throw mapPersistenceError(err);
      }
    },
  };
}

export const prismaProjectRepository: ProjectRepository = {
  create(data) {
    return prisma.project.create({ data });
  },
  findManyByOwner(ownerId, skip, take) {
    return prisma.project.findMany({
      where: { ownerId },
      orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
      skip,
      take,
    });
  },
  countByOwner(ownerId) {
    return prisma.project.count({ where: { ownerId } });
  },
  findFirstByIdAndOwner(id, ownerId) {
    return prisma.project.findFirst({ where: { id, ownerId } });
  },
  deleteByIdAndOwner(id, ownerId) {
    return prisma.project.deleteMany({ where: { id, ownerId } });
  },
  findPolicyById(id) {
    return prisma.policy.findUnique({ where: { id }, select: { id: true } });
  },
  findPolicyByVersion(version) {
    return prisma.policy.findUnique({ where: { version }, select: { id: true } });
  },
};

export const defaultProjectService: ProjectService = createProjectService(prismaProjectRepository);
