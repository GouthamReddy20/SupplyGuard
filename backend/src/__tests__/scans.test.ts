import { randomUUID } from 'node:crypto';
import { Prisma } from '@prisma/client';
import type { NextFunction, Request, Response } from 'express';
import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import { createApp } from '../app.js';
import { HttpError } from '../middleware/errorHandler.js';
import type { AuthenticatedUser } from '../middleware/requireAuth.js';
import type { GitHubService } from '../services/github.service.js';
import {
  createScanService,
  type OwnedProjectSummary,
  type ScanRecord,
  type ScanRepository,
} from '../services/scan.service.js';
import { ACTIVE_SCAN_STATUSES } from '../services/scanLifecycle.service.js';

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

const PROJECT_A: OwnedProjectSummary & { ownerId: string } = {
  id: '33333333-3333-4333-8333-333333333333',
  ownerId: USER_A.id,
  repoOwner: 'expressjs',
  repoName: 'express',
  defaultBranch: 'main',
};

const SHA_1 = '1'.repeat(40);
const SHA_2 = '2'.repeat(40);

function createInMemoryScanRepo(initialScans: ScanRecord[] = []): ScanRepository & {
  scans: ScanRecord[];
} {
  const scans = [...initialScans];

  return {
    scans,
    async findOwnedProject(projectId, ownerId) {
      if (projectId === PROJECT_A.id && ownerId === PROJECT_A.ownerId) {
        return {
          id: PROJECT_A.id,
          repoOwner: PROJECT_A.repoOwner,
          repoName: PROJECT_A.repoName,
          defaultBranch: PROJECT_A.defaultBranch,
        };
      }
      return null;
    },
    async findByIdempotencyKey(projectId, idempotencyKey) {
      return (
        scans.find((s) => s.projectId === projectId && s.idempotencyKey === idempotencyKey) ?? null
      );
    },
    async findActiveByProjectAndSha(projectId, commitSha) {
      return (
        scans.find(
          (s) =>
            s.projectId === projectId &&
            s.resolvedCommitSha === commitSha &&
            ACTIVE_SCAN_STATUSES.includes(s.lifecycleStatus),
        ) ?? null
      );
    },
    async createQueuedScan(data) {
      const record: ScanRecord = {
        id: randomUUID(),
        projectId: data.projectId,
        requestedRef: data.requestedRef,
        resolvedCommitSha: data.resolvedCommitSha,
        lifecycleStatus: 'QUEUED',
        idempotencyKey: data.idempotencyKey,
        errorCode: null,
        errorMessage: null,
        startedAt: null,
        completedAt: null,
        createdAt: new Date(),
      };
      scans.push(record);
      return record;
    },
    async findManyByProject(projectId, skip, take) {
      return scans
        .filter((s) => s.projectId === projectId)
        .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime() || b.id.localeCompare(a.id))
        .slice(skip, skip + take);
    },
    async countByProject(projectId) {
      return scans.filter((s) => s.projectId === projectId).length;
    },
    async findByIdAndOwner(scanId, ownerId) {
      const found = scans.find((s) => s.id === scanId);
      if (!found || ownerId !== PROJECT_A.ownerId) {
        return null;
      }
      return found;
    },
  };
}

function makeScanTestApp(
  repo: ScanRepository,
  githubService: GitHubService,
  activeUser: AuthenticatedUser = USER_A,
) {
  let currentUser = activeUser;
  const authMiddleware = (req: Request, _res: Response, next: NextFunction) => {
    req.user = currentUser;
    next();
  };
  return {
    app: createApp({
      authMiddleware,
      scanService: createScanService(repo, githubService),
    }),
    setActiveUser(user: AuthenticatedUser) {
      currentUser = user;
    },
  };
}

describe('Scan queueing, idempotency, and ownership APIs', () => {
  it('queues a QUEUED scan with resolved 40-char SHA and replays Idempotency-Key even during GitHub outage', async () => {
    const repo = createInMemoryScanRepo();
    let githubDown = false;
    const githubService: GitHubService = {
      async verifyPublicRepository() {
        return { defaultBranch: 'main', archived: false };
      },
      async resolveRefToCommitSha() {
        if (githubDown) {
          throw new HttpError(503, 'GITHUB_UNAVAILABLE', 'GitHub outage');
        }
        return SHA_1;
      },
    };
    const { app } = makeScanTestApp(repo, githubService);

    // Omitted ref -> uses project.defaultBranch ('main')
    const created = await request(app)
      .post(`/api/v1/projects/${PROJECT_A.id}/scans`)
      .set('Idempotency-Key', 'req-key-1')
      .send({});

    expect(created.status).toBe(202);
    expect(created.body.deduplicated).toBe(false);
    expect(created.body.scan).toMatchObject({
      projectId: PROJECT_A.id,
      requestedRef: 'main',
      resolvedCommitSha: SHA_1,
      lifecycleStatus: 'QUEUED',
      idempotencyKey: 'req-key-1',
    });

    // Replay with explicit defaultBranch ('main') during GitHub outage -> 200 IDEMPOTENCY_KEY_REPLAY
    githubDown = true;
    const replay = await request(app)
      .post(`/api/v1/projects/${PROJECT_A.id}/scans`)
      .set('Idempotency-Key', 'req-key-1')
      .send({ ref: 'main' });

    expect(replay.status).toBe(200);
    expect(replay.body.deduplicated).toBe(true);
    expect(replay.body.reason).toBe('IDEMPOTENCY_KEY_REPLAY');
    expect(replay.body.scan.id).toBe(created.body.scan.id);

    // Same key with different ref -> 409 IDEMPOTENCY_KEY_CONFLICT
    const conflict = await request(app)
      .post(`/api/v1/projects/${PROJECT_A.id}/scans`)
      .set('Idempotency-Key', 'req-key-1')
      .send({ ref: 'release/v2' });
    expect(conflict.status).toBe(409);
    expect(conflict.body.error.code).toBe('IDEMPOTENCY_KEY_CONFLICT');
  });

  it('deduplicates active scans for the same (projectId, sha) and handles branch movement + P2002 races', async () => {
    const repo = createInMemoryScanRepo();
    let currentSha = SHA_1;
    const githubService: GitHubService = {
      async verifyPublicRepository() {
        return { defaultBranch: 'main', archived: false };
      },
      async resolveRefToCommitSha() {
        return currentSha;
      },
    };
    const { app } = makeScanTestApp(repo, githubService);

    const first = await request(app).post(`/api/v1/projects/${PROJECT_A.id}/scans`).send({});
    expect(first.status).toBe(202);

    // Different/no key but same SHA while active -> 200 ACTIVE_SCAN_EXISTS
    const dupActive = await request(app)
      .post(`/api/v1/projects/${PROJECT_A.id}/scans`)
      .set('Idempotency-Key', 'req-key-2')
      .send({ ref: 'main' });
    expect(dupActive.status).toBe(200);
    expect(dupActive.body.deduplicated).toBe(true);
    expect(dupActive.body.reason).toBe('ACTIVE_SCAN_EXISTS');

    // Branch moves to SHA_2 -> new scan allowed
    currentSha = SHA_2;
    const moved = await request(app).post(`/api/v1/projects/${PROJECT_A.id}/scans`).send({});
    expect(moved.status).toBe(202);
    expect(moved.body.scan.resolvedCommitSha).toBe(SHA_2);

    // Concurrent P2002 race recovery
    const raceRepo: ScanRepository = {
      ...repo,
      findActiveByProjectAndSha: vi
        .fn()
        .mockResolvedValueOnce(null)
        .mockResolvedValueOnce(repo.scans[0]!),
      async createQueuedScan() {
        throw new Prisma.PrismaClientKnownRequestError('Unique', {
          code: 'P2002',
          clientVersion: '6.19.3',
        });
      },
    };
    const raceApp = makeScanTestApp(raceRepo, githubService).app;
    const raceRes = await request(raceApp).post(`/api/v1/projects/${PROJECT_A.id}/scans`).send({});
    expect(raceRes.status).toBe(200);
    expect(raceRes.body.deduplicated).toBe(true);
    expect(raceRes.body.reason).toBe('ACTIVE_SCAN_EXISTS');
  });

  it('enforces cross-user isolation on scan creation, listing, and retrieval (404)', async () => {
    const repo = createInMemoryScanRepo();
    const githubService: GitHubService = {
      async verifyPublicRepository() {
        return { defaultBranch: 'main', archived: false };
      },
      async resolveRefToCommitSha() {
        return SHA_1;
      },
    };
    const { app, setActiveUser } = makeScanTestApp(repo, githubService, USER_A);

    const created = await request(app).post(`/api/v1/projects/${PROJECT_A.id}/scans`).send({});
    expect(created.status).toBe(202);
    const scanId = created.body.scan.id as string;

    // Switch to User B
    setActiveUser(USER_B);
    expect(
      (await request(app).post(`/api/v1/projects/${PROJECT_A.id}/scans`).send({})).status,
    ).toBe(404);
    expect((await request(app).get(`/api/v1/projects/${PROJECT_A.id}/scans`)).status).toBe(404);
    expect((await request(app).get(`/api/v1/scans/${scanId}`)).status).toBe(404);

    // Invalid Idempotency-Key -> 400
    setActiveUser(USER_A);
    const badKey = await request(app)
      .post(`/api/v1/projects/${PROJECT_A.id}/scans`)
      .set('Idempotency-Key', 'bad key!')
      .send({});
    expect(badKey.status).toBe(400);
    expect(badKey.body.error.code).toBe('VALIDATION_ERROR');
  });
});
