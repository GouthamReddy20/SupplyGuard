import { randomUUID } from 'node:crypto';
import { Prisma } from '@prisma/client';
import type { NextFunction, Request, Response } from 'express';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createApp } from '../app.js';
import { env } from '../config/env.js';
import { createRequireAuth, type AuthenticatedUser } from '../middleware/requireAuth.js';
import {
  createProjectService,
  type ProjectRecord,
  type ProjectRepository,
  type ProjectService,
} from '../services/project.service.js';
import type { GitHubService } from '../services/github.service.js';

const STUB_GITHUB_SERVICE: GitHubService = {
  async verifyPublicRepository() {
    return { defaultBranch: 'main', archived: false };
  },
  async resolveRefToCommitSha() {
    return '0123456789abcdef0123456789abcdef01234567';
  },
};

const USER_A: AuthenticatedUser = {
  id: '11111111-1111-4111-8111-111111111111',
  supabaseAuthId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  email: 'usera@example.com',
  displayName: null,
  role: 'RESEARCHER',
};

const USER_B: AuthenticatedUser = {
  id: '22222222-2222-4222-8222-222222222222',
  supabaseAuthId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
  email: 'userb@example.com',
  displayName: null,
  role: 'RESEARCHER',
};

const POLICY_V1_ID = '33333333-3333-4333-8333-333333333333';

function createInMemoryProjectRepo(options?: {
  seedPolicies?: Array<{ id: string; version: string }>;
  seedProjects?: ProjectRecord[];
}): ProjectRepository & { projects: ProjectRecord[] } {
  const policies = [...(options?.seedPolicies ?? [{ id: POLICY_V1_ID, version: 'policy_v1' }])];
  const projects = [...(options?.seedProjects ?? [])];

  return {
    projects,
    async create(data) {
      const duplicate = projects.find(
        (p) =>
          p.ownerId === data.ownerId &&
          p.repoOwner === data.repoOwner &&
          p.repoName === data.repoName,
      );
      if (duplicate) {
        throw new Prisma.PrismaClientKnownRequestError('Unique constraint failed', {
          code: 'P2002',
          clientVersion: '6.19.3',
          meta: { target: ['ownerId', 'repoOwner', 'repoName'] },
        });
      }
      const now = new Date();
      const record: ProjectRecord = {
        id: randomUUID(),
        ownerId: data.ownerId,
        defaultPolicyId: data.defaultPolicyId,
        name: data.name,
        repoOwner: data.repoOwner,
        repoName: data.repoName,
        repoUrl: data.repoUrl,
        defaultBranch: data.defaultBranch,
        createdAt: now,
        updatedAt: now,
      };
      projects.push(record);
      return { ...record };
    },
    async findManyByOwner(ownerId, skip, take) {
      return projects
        .filter((p) => p.ownerId === ownerId)
        .sort((a, b) => {
          const timeDiff = b.createdAt.getTime() - a.createdAt.getTime();
          if (timeDiff !== 0) return timeDiff;
          return b.id.localeCompare(a.id);
        })
        .slice(skip, skip + take)
        .map((p) => ({ ...p }));
    },
    async countByOwner(ownerId) {
      return projects.filter((p) => p.ownerId === ownerId).length;
    },
    async findFirstByIdAndOwner(id, ownerId) {
      const found = projects.find((p) => p.id === id && p.ownerId === ownerId);
      return found ? { ...found } : null;
    },
    async deleteByIdAndOwner(id, ownerId) {
      const idx = projects.findIndex((p) => p.id === id && p.ownerId === ownerId);
      if (idx === -1) {
        return { count: 0 };
      }
      projects.splice(idx, 1);
      return { count: 1 };
    },
    async findPolicyById(id) {
      const found = policies.find((p) => p.id === id);
      return found ? { id: found.id } : null;
    },
    async findPolicyByVersion(version) {
      const found = policies.find((p) => p.version === version);
      return found ? { id: found.id } : null;
    },
  };
}

function makeTestApp(repo: ProjectRepository, activeUser: AuthenticatedUser = USER_A) {
  let currentUser = activeUser;
  const authMiddleware = (req: Request, _res: Response, next: NextFunction) => {
    req.user = currentUser;
    next();
  };
  return {
    app: createApp({
      authMiddleware,
      projectService: createProjectService(repo, STUB_GITHUB_SERVICE),
    }),
    setActiveUser(user: AuthenticatedUser) {
      currentUser = user;
    },
  };
}

describe('Project management CRUD APIs (/api/v1/projects)', () => {
  it('enforces real requireAuth by default and fails closed 503 when auth is unconfigured', async () => {
    const prodApp = createApp();
    const id = randomUUID();
    const expectedStatus = env.supabaseUrl ? 401 : 503;
    const expectedCode = env.supabaseUrl ? 'MISSING_TOKEN' : 'AUTH_NOT_CONFIGURED';

    for (const reqPromise of [
      request(prodApp).post('/api/v1/projects').send({ repoUrl: 'https://github.com/a/b' }),
      request(prodApp).get('/api/v1/projects'),
      request(prodApp).get(`/api/v1/projects/${id}`),
      request(prodApp).delete(`/api/v1/projects/${id}`),
    ]) {
      const res = await reqPromise;
      expect(res.status).toBe(expectedStatus);
      expect(res.body.error.code).toBe(expectedCode);
    }

    const unconfiguredApp = createApp({
      authMiddleware: createRequireAuth({ jwksUrl: '', jwtIssuer: '' }),
    });
    const unconfiguredRes = await request(unconfiguredApp).get('/api/v1/projects');
    expect(unconfiguredRes.status).toBe(503);
    expect(unconfiguredRes.body.error.code).toBe('AUTH_NOT_CONFIGURED');
  });

  it('creates a project with normalized fields, default policy_v1, and explicit ProjectDto', async () => {
    const repo = createInMemoryProjectRepo();
    const { app } = makeTestApp(repo);

    const res = await request(app).post('/api/v1/projects').send({
      repoUrl: 'https://GitHub.com/ExpressJS/Express.git',
    });

    expect(res.status).toBe(201);
    expect(res.body.project).toEqual({
      id: expect.any(String),
      name: 'expressjs/express',
      repoOwner: 'expressjs',
      repoName: 'express',
      repoUrl: 'https://github.com/expressjs/express',
      defaultBranch: 'main',
      defaultPolicyId: POLICY_V1_ID,
      createdAt: expect.any(String),
      updatedAt: expect.any(String),
    });
    expect(res.body.project.ownerId).toBeUndefined();
  });

  it('sets defaultPolicyId to null when omitted and policy_v1 is absent, and rejects unknown defaultPolicyId', async () => {
    const unseededRepo = createInMemoryProjectRepo({ seedPolicies: [] });
    const { app } = makeTestApp(unseededRepo);

    const created = await request(app).post('/api/v1/projects').send({
      repoUrl: 'https://github.com/org/repo-one',
    });
    expect(created.status).toBe(201);
    expect(created.body.project.defaultPolicyId).toBeNull();

    const badPolicy = await request(app).post('/api/v1/projects').send({
      repoUrl: 'https://github.com/org/repo-two',
      defaultPolicyId: '44444444-4444-4444-8444-444444444444',
    });
    expect(badPolicy.status).toBe(400);
    expect(badPolicy.body.error.code).toBe('VALIDATION_ERROR');
  });

  it('rejects unknown fields (ownerId/userId spoofing), invalid branch components, and malformed JSON', async () => {
    const repo = createInMemoryProjectRepo();
    const { app } = makeTestApp(repo);

    // Spoofing ownerId / unknown field
    const spoofRes = await request(app).post('/api/v1/projects').send({
      repoUrl: 'https://github.com/expressjs/express',
      ownerId: USER_B.id,
    });
    expect(spoofRes.status).toBe(400);
    expect(spoofRes.body.error.code).toBe('VALIDATION_ERROR');

    // Invalid branch components
    for (const badBranch of [
      '',
      ' ',
      '.hidden',
      'feature.',
      'refs/heads/main.lock',
      'feature/.dot',
      'a@{b}',
      'a..b',
      'a//b',
      '/main',
      'main/',
      'a b',
      'a\\b',
    ]) {
      const branchRes = await request(app).post('/api/v1/projects').send({
        repoUrl: 'https://github.com/expressjs/express',
        defaultBranch: badBranch,
      });
      expect(branchRes.status).toBe(400);
      expect(branchRes.body.error.code).toBe('VALIDATION_ERROR');
    }

    // Valid branch with slash and dots
    const validBranch = await request(app).post('/api/v1/projects').send({
      repoUrl: 'https://github.com/expressjs/express',
      defaultBranch: 'release/v1.2-rc_1',
    });
    expect(validBranch.status).toBe(201);
    expect(validBranch.body.project.defaultBranch).toBe('release/v1.2-rc_1');

    // Malformed JSON
    const malformedJson = await request(app)
      .post('/api/v1/projects')
      .set('Content-Type', 'application/json')
      .send('{"repoUrl": ');
    expect(malformedJson.status).toBe(400);
    expect(malformedJson.body.error.code).toBe('INVALID_JSON');
    expect(typeof malformedJson.body.error.requestId).toBe('string');
  });

  it('rejects duplicate repository registration case-insensitively with 409 PROJECT_ALREADY_EXISTS', async () => {
    const repo = createInMemoryProjectRepo();
    const { app } = makeTestApp(repo);

    const first = await request(app).post('/api/v1/projects').send({
      repoUrl: 'https://github.com/ExpressJS/Express',
    });
    expect(first.status).toBe(201);

    const dup = await request(app).post('/api/v1/projects').send({
      repoUrl: 'https://github.com/expressjs/express.git',
    });
    expect(dup.status).toBe(409);
    expect(dup.body.error.code).toBe('PROJECT_ALREADY_EXISTS');
  });

  it('enforces cross-user isolation on GET and DELETE (404 without deleting other users data)', async () => {
    const repo = createInMemoryProjectRepo();
    const { app, setActiveUser } = makeTestApp(repo, USER_A);

    const created = await request(app).post('/api/v1/projects').send({
      repoUrl: 'https://github.com/expressjs/express',
    });
    expect(created.status).toBe(201);
    const projectId = created.body.project.id as string;

    // Switch to User B
    setActiveUser(USER_B);

    const listB = await request(app).get('/api/v1/projects');
    expect(listB.status).toBe(200);
    expect(listB.body).toEqual({
      items: [],
      pagination: { page: 1, limit: 20, total: 0, totalPages: 0 },
    });

    const getB = await request(app).get(`/api/v1/projects/${projectId}`);
    expect(getB.status).toBe(404);
    expect(getB.body.error.code).toBe('PROJECT_NOT_FOUND');

    const deleteB = await request(app).delete(`/api/v1/projects/${projectId}`);
    expect(deleteB.status).toBe(404);
    expect(deleteB.body.error.code).toBe('PROJECT_NOT_FOUND');

    // Switch back to User A — still intact and deletable
    setActiveUser(USER_A);
    const getA = await request(app).get(`/api/v1/projects/${projectId}`);
    expect(getA.status).toBe(200);

    const deleteA = await request(app).delete(`/api/v1/projects/${projectId}`);
    expect(deleteA.status).toBe(204);

    const getAfterDelete = await request(app).get(`/api/v1/projects/${projectId}`);
    expect(getAfterDelete.status).toBe(404);
  });

  it('paginates projects deterministically when createdAt timestamps are identical', async () => {
    const sameTime = new Date('2026-12-10T12:00:00.000Z');
    const seeded: ProjectRecord[] = [
      {
        id: '00000000-0000-4000-8000-000000000001',
        ownerId: USER_A.id,
        defaultPolicyId: POLICY_V1_ID,
        name: 'org/p1',
        repoOwner: 'org',
        repoName: 'p1',
        repoUrl: 'https://github.com/org/p1',
        defaultBranch: 'main',
        createdAt: sameTime,
        updatedAt: sameTime,
      },
      {
        id: '00000000-0000-4000-8000-000000000003',
        ownerId: USER_A.id,
        defaultPolicyId: POLICY_V1_ID,
        name: 'org/p3',
        repoOwner: 'org',
        repoName: 'p3',
        repoUrl: 'https://github.com/org/p3',
        defaultBranch: 'main',
        createdAt: sameTime,
        updatedAt: sameTime,
      },
      {
        id: '00000000-0000-4000-8000-000000000002',
        ownerId: USER_A.id,
        defaultPolicyId: POLICY_V1_ID,
        name: 'org/p2',
        repoOwner: 'org',
        repoName: 'p2',
        repoUrl: 'https://github.com/org/p2',
        defaultBranch: 'main',
        createdAt: sameTime,
        updatedAt: sameTime,
      },
    ];
    const repo = createInMemoryProjectRepo({ seedProjects: seeded });
    const { app } = makeTestApp(repo);

    const page1 = await request(app).get('/api/v1/projects?page=1&limit=2');
    expect(page1.status).toBe(200);
    expect(page1.body.pagination).toEqual({ page: 1, limit: 2, total: 3, totalPages: 2 });
    expect(page1.body.items.map((p: { id: string }) => p.id)).toEqual([
      '00000000-0000-4000-8000-000000000003',
      '00000000-0000-4000-8000-000000000002',
    ]);

    const page2 = await request(app).get('/api/v1/projects?page=2&limit=2');
    expect(page2.status).toBe(200);
    expect(page2.body.items.map((p: { id: string }) => p.id)).toEqual([
      '00000000-0000-4000-8000-000000000001',
    ]);

    // Invalid pagination & unknown query param & invalid UUID param
    expect((await request(app).get('/api/v1/projects?page=0')).status).toBe(400);
    expect((await request(app).get('/api/v1/projects?limit=101')).status).toBe(400);
    expect((await request(app).get('/api/v1/projects?extra=1')).status).toBe(400);
    expect((await request(app).get('/api/v1/projects/not-a-uuid')).status).toBe(400);
    expect((await request(app).delete('/api/v1/projects/not-a-uuid')).status).toBe(400);
  });

  it('maps unrelated P2002, P2003 (defaultPolicyId vs ownerId), and DB outages safely', async () => {
    const baseRepo = createInMemoryProjectRepo();

    // Unrelated P2002 -> 500 INTERNAL_SERVER_ERROR (not 409)
    const unrelatedUniqueRepo: ProjectRepository = {
      ...baseRepo,
      async create() {
        throw new Prisma.PrismaClientKnownRequestError('Unique', {
          code: 'P2002',
          clientVersion: '6.19.3',
          meta: { target: ['unrelated_field'] },
        });
      },
    };
    const resUnrelatedP2002 = await request(makeTestApp(unrelatedUniqueRepo).app)
      .post('/api/v1/projects')
      .send({ repoUrl: 'https://github.com/org/repo' });
    expect(resUnrelatedP2002.status).toBe(500);
    expect(resUnrelatedP2002.body.error.code).toBe('INTERNAL_SERVER_ERROR');

    // P2003 on defaultPolicyId -> 400 VALIDATION_ERROR
    const policyFkRepo: ProjectRepository = {
      ...baseRepo,
      async create() {
        throw new Prisma.PrismaClientKnownRequestError('FK', {
          code: 'P2003',
          clientVersion: '6.19.3',
          meta: { field_name: 'Project_defaultPolicyId_fkey' },
        });
      },
    };
    const resPolicyFk = await request(makeTestApp(policyFkRepo).app)
      .post('/api/v1/projects')
      .send({ repoUrl: 'https://github.com/org/repo' });
    expect(resPolicyFk.status).toBe(400);
    expect(resPolicyFk.body.error.code).toBe('VALIDATION_ERROR');

    // Unrelated P2003 (ownerId) -> 500 INTERNAL_SERVER_ERROR (not 400)
    const ownerFkRepo: ProjectRepository = {
      ...baseRepo,
      async create() {
        throw new Prisma.PrismaClientKnownRequestError('FK', {
          code: 'P2003',
          clientVersion: '6.19.3',
          meta: { field_name: 'Project_ownerId_fkey' },
        });
      },
    };
    const resOwnerFk = await request(makeTestApp(ownerFkRepo).app)
      .post('/api/v1/projects')
      .send({ repoUrl: 'https://github.com/org/repo' });
    expect(resOwnerFk.status).toBe(500);
    expect(resOwnerFk.body.error.code).toBe('INTERNAL_SERVER_ERROR');

    // DB outages across policy lookup, read, and delete -> 503 DATABASE_UNAVAILABLE
    const outageRepo: ProjectRepository = {
      async create() {
        throw new Error('P1001 db down');
      },
      async findManyByOwner() {
        throw new Error('P1001 db down');
      },
      async countByOwner() {
        throw new Error('P1001 db down');
      },
      async findFirstByIdAndOwner() {
        throw new Error('P1001 db down');
      },
      async deleteByIdAndOwner() {
        throw new Error('P1001 db down');
      },
      async findPolicyById() {
        throw new Error('P1001 db down');
      },
      async findPolicyByVersion() {
        throw new Error('P1001 db down');
      },
    };
    const outageApp = makeTestApp(outageRepo).app;
    const id = randomUUID();
    for (const r of [
      await request(outageApp).post('/api/v1/projects').send({ repoUrl: 'https://github.com/a/b' }),
      await request(outageApp).get('/api/v1/projects'),
      await request(outageApp).get(`/api/v1/projects/${id}`),
      await request(outageApp).delete(`/api/v1/projects/${id}`),
    ]) {
      expect(r.status).toBe(503);
      expect(r.body.error.code).toBe('DATABASE_UNAVAILABLE');
      expect(r.body.error.message).not.toContain('P1001');
    }
  });

  it('rejects duplicate, missing, additional, and unrelated P2002 targets while matching exact constraint and 3-field set', async () => {
    const baseRepo = createInMemoryProjectRepo();

    for (const badTarget of [
      ['ownerId', 'ownerId', 'repoOwner'],
      ['ownerId', 'repoOwner'],
      ['ownerId', 'repoOwner', 'repoName', 'extra'],
      ['ownerId', 'repoOwner', 'other'],
      'User_email_key',
    ]) {
      const repo: ProjectRepository = {
        ...baseRepo,
        async create() {
          throw new Prisma.PrismaClientKnownRequestError('Unique', {
            code: 'P2002',
            clientVersion: '6.19.3',
            meta: { target: badTarget },
          });
        },
      };
      const res = await request(makeTestApp(repo).app)
        .post('/api/v1/projects')
        .send({ repoUrl: 'https://github.com/org/repo' });
      expect(res.status).toBe(500);
      expect(res.body.error.code).toBe('INTERNAL_SERVER_ERROR');
    }

    const exactConstraintRepo: ProjectRepository = {
      ...baseRepo,
      async create() {
        throw new Prisma.PrismaClientKnownRequestError('Unique', {
          code: 'P2002',
          clientVersion: '6.19.3',
          meta: { target: 'Project_ownerId_repoOwner_repoName_key' },
        });
      },
    };
    const exactRes = await request(makeTestApp(exactConstraintRepo).app)
      .post('/api/v1/projects')
      .send({ repoUrl: 'https://github.com/org/repo' });
    expect(exactRes.status).toBe(409);
    expect(exactRes.body.error.code).toBe('PROJECT_ALREADY_EXISTS');
  });

  it('rejects misleading substring P2003 field_name values while accepting exact defaultPolicyId metadata', async () => {
    const baseRepo = createInMemoryProjectRepo();

    for (const misleadingMeta of [
      { field_name: 'OtherTable_defaultPolicyId_fkey' },
      { field_name: 'fake_defaultPolicyId' },
      { constraint: 'Other_Project_defaultPolicyId_fkey' },
    ]) {
      const repo: ProjectRepository = {
        ...baseRepo,
        async create() {
          throw new Prisma.PrismaClientKnownRequestError('FK', {
            code: 'P2003',
            clientVersion: '6.19.3',
            meta: misleadingMeta,
          });
        },
      };
      const res = await request(makeTestApp(repo).app)
        .post('/api/v1/projects')
        .send({ repoUrl: 'https://github.com/org/repo' });
      expect(res.status).toBe(500);
      expect(res.body.error.code).toBe('INTERNAL_SERVER_ERROR');
    }

    for (const exactMeta of [
      { field_name: 'defaultPolicyId' },
      { constraint: 'Project_defaultPolicyId_fkey' },
    ]) {
      const repo: ProjectRepository = {
        ...baseRepo,
        async create() {
          throw new Prisma.PrismaClientKnownRequestError('FK', {
            code: 'P2003',
            clientVersion: '6.19.3',
            meta: exactMeta,
          });
        },
      };
      const res = await request(makeTestApp(repo).app)
        .post('/api/v1/projects')
        .send({ repoUrl: 'https://github.com/org/repo' });
      expect(res.status).toBe(400);
      expect(res.body.error.code).toBe('VALIDATION_ERROR');
    }
  });

  it('does not classify an unrelated SyntaxError with status 400 as INVALID_JSON', async () => {
    const throwingService: ProjectService = {
      async createProject() {
        const err = Object.assign(new SyntaxError('Unrelated syntax failure'), { status: 400 });
        throw err;
      },
      async listProjects() {
        throw new Error('unused');
      },
      async getProjectById() {
        throw new Error('unused');
      },
      async deleteProject() {
        throw new Error('unused');
      },
    };

    const app = createApp({
      authMiddleware: (req, _res, next) => {
        req.user = USER_A;
        next();
      },
      projectService: throwingService,
    });

    const res = await request(app)
      .post('/api/v1/projects')
      .send({ repoUrl: 'https://github.com/org/repo' });
    expect(res.status).toBe(500);
    expect(res.body.error.code).toBe('INTERNAL_SERVER_ERROR');
    expect(res.body.error.code).not.toBe('INVALID_JSON');
  });
});
