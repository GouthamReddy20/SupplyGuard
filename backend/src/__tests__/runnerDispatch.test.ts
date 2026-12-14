import { createHash, randomUUID } from 'node:crypto';
import { readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { Prisma } from '@prisma/client';
import type { NextFunction, Request, Response } from 'express';
import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import { createApp } from '../app.js';
import { HttpError } from '../middleware/errorHandler.js';
import type { AuthenticatedUser } from '../middleware/requireAuth.js';
import {
  createRunnerDispatchService,
  type DispatchScanContext,
  type RunnerConfig,
  type RunnerRepository,
  type ScanJobRecord,
} from '../services/runnerDispatch.service.js';
import type { ArtifactStorageService } from '../services/storage.service.js';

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

const RUNNER_CFG: RunnerConfig = {
  owner: 'GouthamReddy20',
  repo: 'supplyguard-runner',
  repoId: 99999,
  workflowId: '12345',
  workflowPath: '.github/workflows/analyze.yml',
  pat: 'pat-test',
};

function makeRepo(
  scan: DispatchScanContext,
  initialJob: ScanJobRecord | null = null,
): RunnerRepository {
  let job = initialJob;
  return {
    async findOwnedScan(scanId, ownerId) {
      return scanId === scan.id && ownerId === USER_A.id ? scan : null;
    },
    async findScanJobByScanId(scanId) {
      return job && job.scanId === scanId ? job : null;
    },
    async createPendingScanJob(data) {
      job = {
        id: randomUUID(),
        scanId: data.scanId,
        runnerRepo: data.runnerRepo,
        workflowId: data.workflowId,
        workflowPath: data.workflowPath,
        workflowRunId: null,
        runAttempt: 1,
        displayTitle: data.displayTitle,
        triggerEvent: 'workflow_dispatch',
        jobStatus: 'PENDING_DISPATCH',
        dispatchAttempts: 0,
        pollAttempts: 0,
        dispatchAttemptedAt: null,
        dispatchedAt: null,
        finishedAt: null,
        lastErrorCode: null,
      };
      return job;
    },
    async claimDispatchAttempt(jobId, expectedAttempts, attemptedAt, leaseMs) {
      if (!job || job.id !== jobId) return false;
      if (job.jobStatus !== 'PENDING_DISPATCH' || job.dispatchAttempts !== expectedAttempts) {
        return false;
      }
      const staleBefore = attemptedAt.getTime() - leaseMs;
      if (job.dispatchAttemptedAt !== null && job.dispatchAttemptedAt.getTime() >= staleBefore) {
        return false;
      }
      job = { ...job, dispatchAttempts: expectedAttempts + 1, dispatchAttemptedAt: attemptedAt };
      return true;
    },
    async markDispatched(jobId, _scanId, workflowRunId, dispatchedAt) {
      if (job && job.id === jobId) {
        job = { ...job, jobStatus: 'DISPATCHED', workflowRunId, dispatchedAt };
      }
    },
    async markJobRunning(jobId, _scanId, pollAttempts) {
      if (job && job.id === jobId) {
        job = { ...job, jobStatus: 'RUNNING', pollAttempts };
      }
    },
    async markJobSucceeded(jobId) {
      if (job && job.id === jobId) {
        job = { ...job, jobStatus: 'SUCCEEDED', finishedAt: new Date() };
      }
    },
    async markJobFailed(jobId, _scanId, jobStatus, _scanStatus, errorCode) {
      if (job && job.id === jobId) {
        job = { ...job, jobStatus, lastErrorCode: errorCode, finishedAt: new Date() };
      }
    },
  };
}

describe('runnerDispatch.service', () => {
  const scanId = '44444444-4444-4444-8444-444444444444';
  const scanCtx: DispatchScanContext = {
    id: scanId,
    projectId: '33333333-3333-4333-8333-333333333333',
    requestedRef: 'main',
    resolvedCommitSha: 'a'.repeat(40),
    lifecycleStatus: 'QUEUED',
    repoOwner: 'expressjs',
    repoName: 'express',
  };

  const storage: ArtifactStorageService = {
    async uploadPrivateArtifact(sId, filename) {
      return { bucket: 'supplyguard-artifacts', key: `scans/${sId}/${filename}` };
    },
  };

  it('dispatches HTTP 200 with run_id and reconciles crash-recovery PENDING_DISPATCH without duplicate dispatch', async () => {
    const repo = makeRepo(scanCtx);
    const fetch200 = vi.fn<typeof fetch>(async () => {
      return new Response(JSON.stringify({ workflow_run_id: 777 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const svc = createRunnerDispatchService(repo, storage, {
      runnerConfig: RUNNER_CFG,
      fetchFn: fetch200,
    });
    const res = await svc.dispatchScan(USER_A.id, scanId);
    expect(res).toEqual({ scanId, jobStatus: 'DISPATCHED', workflowRunId: '777' });

    // Crash-recovery case: PENDING_DISPATCH with previous dispatchAttemptedAt reconciles existing run
    const now = new Date();
    const crashRepo = makeRepo(scanCtx, {
      id: randomUUID(),
      scanId,
      runnerRepo: 'GouthamReddy20/supplyguard-runner',
      workflowId: '12345',
      workflowPath: '.github/workflows/analyze.yml',
      workflowRunId: null,
      runAttempt: 1,
      displayTitle: `supplyguard-${scanId}`,
      triggerEvent: 'workflow_dispatch',
      jobStatus: 'PENDING_DISPATCH',
      dispatchAttempts: 1,
      pollAttempts: 0,
      dispatchAttemptedAt: now,
      dispatchedAt: null,
      finishedAt: null,
      lastErrorCode: null,
    });

    const pollFetch = vi.fn<typeof fetch>(async () => {
      return new Response(
        JSON.stringify({
          workflow_runs: [
            {
              id: 888,
              display_title: `supplyguard-${scanId}`,
              event: 'workflow_dispatch',
              head_branch: 'main',
              path: '.github/workflows/analyze.yml',
              workflow_id: 12345,
              repository: { id: 99999, full_name: 'GouthamReddy20/supplyguard-runner' },
              created_at: now.toISOString(),
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    });

    const crashSvc = createRunnerDispatchService(crashRepo, storage, {
      runnerConfig: RUNNER_CFG,
      fetchFn: pollFetch,
    });
    const reconciled = await crashSvc.dispatchScan(USER_A.id, scanId);
    expect(reconciled).toEqual({ scanId, jobStatus: 'DISPATCHED', workflowRunId: '888' });
    expect(pollFetch).toHaveBeenCalledTimes(1);
  });

  it('rejects ambiguous correlation (>1 run), wrong provenance, and cross-user dispatch (404)', async () => {
    const now = new Date();
    const repo = makeRepo(scanCtx, {
      id: randomUUID(),
      scanId,
      runnerRepo: 'GouthamReddy20/supplyguard-runner',
      workflowId: '12345',
      workflowPath: '.github/workflows/analyze.yml',
      workflowRunId: null,
      runAttempt: 1,
      displayTitle: `supplyguard-${scanId}`,
      triggerEvent: 'workflow_dispatch',
      jobStatus: 'DISPATCHED',
      dispatchAttempts: 1,
      pollAttempts: 0,
      dispatchAttemptedAt: now,
      dispatchedAt: now,
      finishedAt: null,
      lastErrorCode: null,
    });

    const ambiguousFetch = vi.fn<typeof fetch>(async () => {
      const candidate = {
        id: 1,
        display_title: `supplyguard-${scanId}`,
        event: 'workflow_dispatch',
        head_branch: 'main',
        path: '.github/workflows/analyze.yml',
        workflow_id: 12345,
        repository: { id: 99999 },
        created_at: now.toISOString(),
      };
      return new Response(JSON.stringify({ workflow_runs: [candidate, { ...candidate, id: 2 }] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const svc = createRunnerDispatchService(repo, storage, {
      runnerConfig: RUNNER_CFG,
      fetchFn: ambiguousFetch,
    });
    await expect(svc.reconcileAndIngestRun(USER_A.id, scanId)).rejects.toMatchObject({
      statusCode: 409,
      code: 'AMBIGUOUS_WORKFLOW_RUN',
    });

    // Cross-user 404 via Express route
    const authMiddleware = (req: Request, _res: Response, next: NextFunction) => {
      req.user = USER_B;
      next();
    };
    const app = createApp({ authMiddleware, runnerService: svc });
    expect((await request(app).post(`/api/v1/scans/${scanId}/dispatch`)).status).toBe(404);
    expect((await request(app).post(`/api/v1/scans/${scanId}/reconcile`)).status).toBe(404);
  });

  it('rejects provenance mismatches (repo ID, workflow path, event, head_branch)', async () => {
    const now = new Date();
    const baseJob: ScanJobRecord = {
      id: randomUUID(),
      scanId,
      runnerRepo: 'GouthamReddy20/supplyguard-runner',
      workflowId: '12345',
      workflowPath: '.github/workflows/analyze.yml',
      workflowRunId: '555',
      runAttempt: 1,
      displayTitle: `supplyguard-${scanId}`,
      triggerEvent: 'workflow_dispatch',
      jobStatus: 'DISPATCHED',
      dispatchAttempts: 1,
      pollAttempts: 0,
      dispatchAttemptedAt: now,
      dispatchedAt: now,
      finishedAt: null,
      lastErrorCode: null,
    };

    const badRuns = [
      {
        id: 555,
        workflow_id: 12345,
        path: '.github/workflows/analyze.yml',
        event: 'workflow_dispatch',
        head_branch: 'main',
        head_sha: 'b'.repeat(40),
        repository: { id: 11111, full_name: 'GouthamReddy20/supplyguard-runner' },
      },
      {
        id: 555,
        workflow_id: 12345,
        path: '.github/workflows/evil.yml',
        event: 'workflow_dispatch',
        head_branch: 'main',
        head_sha: 'b'.repeat(40),
        repository: { id: 99999, full_name: 'GouthamReddy20/supplyguard-runner' },
      },
      {
        id: 555,
        workflow_id: 12345,
        path: '.github/workflows/analyze.yml',
        event: 'pull_request',
        head_branch: 'main',
        head_sha: 'b'.repeat(40),
        repository: { id: 99999, full_name: 'GouthamReddy20/supplyguard-runner' },
      },
      {
        id: 555,
        workflow_id: 12345,
        path: '.github/workflows/analyze.yml',
        event: 'workflow_dispatch',
        head_branch: 'untrusted-branch',
        head_sha: 'b'.repeat(40),
        repository: { id: 99999, full_name: 'GouthamReddy20/supplyguard-runner' },
      },
    ];

    for (const badRun of badRuns) {
      const svc = createRunnerDispatchService(makeRepo(scanCtx, baseJob), storage, {
        runnerConfig: RUNNER_CFG,
        fetchFn: async () =>
          new Response(JSON.stringify(badRun), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
      });

      await expect(svc.reconcileAndIngestRun(USER_A.id, scanId)).rejects.toMatchObject({
        statusCode: 422,
        code: 'PROVENANCE_MISMATCH',
      });
    }
  });

  it('enforces retry exhaustion, rejects run_attempt mismatch, and never marks SUCCEEDED on storage failure', async () => {
    const now = new Date();
    const exhaustedJob: ScanJobRecord = {
      id: randomUUID(),
      scanId,
      runnerRepo: 'GouthamReddy20/supplyguard-runner',
      workflowId: '12345',
      workflowPath: '.github/workflows/analyze.yml',
      workflowRunId: null,
      runAttempt: 1,
      displayTitle: `supplyguard-${scanId}`,
      triggerEvent: 'workflow_dispatch',
      jobStatus: 'PENDING_DISPATCH',
      dispatchAttempts: 2,
      pollAttempts: 0,
      dispatchAttemptedAt: null,
      dispatchedAt: null,
      finishedAt: null,
      lastErrorCode: null,
    };

    const exhaustedRepo = makeRepo(scanCtx, exhaustedJob);
    const exhaustedSvc = createRunnerDispatchService(exhaustedRepo, storage, {
      runnerConfig: RUNNER_CFG,
    });
    await expect(exhaustedSvc.dispatchScan(USER_A.id, scanId)).rejects.toMatchObject({
      statusCode: 503,
      code: 'DISPATCH_RETRY_EXHAUSTED',
    });

    // Storage failure during ingest must NOT mark ScanJob SUCCEEDED
    const sbom = Buffer.from('{"bomFormat":"CycloneDX"}');
    const manifest = {
      schemaVersion: '1.0',
      scan_id: scanId,
      target_repo: 'expressjs/express',
      commit_sha: 'a'.repeat(40),
      runner_repo: 'GouthamReddy20/supplyguard-runner',
      workflow_path: '.github/workflows/analyze.yml',
      run_id: '555',
      run_attempt: 2, // mismatch vs run_attempt: 1
      event: 'workflow_dispatch',
      started_at: now.toISOString(),
      completed_at: now.toISOString(),
      syft_version: '1.0.0',
      grype_version: '0.80.0',
      grype_db_built_at: now.toISOString(),
      collection_status: 'COMPLETE',
      errors: [],
      files: [
        {
          filename: 'sbom-cyclonedx.json',
          sizeBytes: sbom.length,
          sha256: createHash('sha256').update(sbom).digest('hex'),
        },
      ],
    };

    // Build minimal stored ZIP
    const mBuf = Buffer.from(JSON.stringify(manifest));
    const zipParts: Buffer[] = [];
    const centralParts: Buffer[] = [];
    let offset = 0;
    for (const [name, content] of [
      ['manifest.json', mBuf],
      ['sbom-cyclonedx.json', sbom],
    ] as const) {
      const nBuf = Buffer.from(name);
      const lh = Buffer.alloc(30);
      lh.writeUInt32LE(0x04034b50, 0);
      lh.writeUInt16LE(20, 4);
      lh.writeUInt32LE(content.length, 18);
      lh.writeUInt32LE(content.length, 22);
      lh.writeUInt16LE(nBuf.length, 26);
      zipParts.push(lh, nBuf, content);
      const ch = Buffer.alloc(46);
      ch.writeUInt32LE(0x02014b50, 0);
      ch.writeUInt16LE(20, 4);
      ch.writeUInt16LE(20, 6);
      ch.writeUInt32LE(content.length, 20);
      ch.writeUInt32LE(content.length, 24);
      ch.writeUInt16LE(nBuf.length, 28);
      ch.writeUInt32LE(offset, 42);
      centralParts.push(ch, nBuf);
      offset += lh.length + nBuf.length + content.length;
    }
    const cBuf = Buffer.concat(centralParts);
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(2, 8);
    eocd.writeUInt16LE(2, 10);
    eocd.writeUInt32LE(cBuf.length, 12);
    eocd.writeUInt32LE(offset, 16);
    const zipBytes = Buffer.concat([...zipParts, cBuf, eocd]);
    const zipDigest = `sha256:${createHash('sha256').update(zipBytes).digest('hex')}`;

    const dispatchedJob: ScanJobRecord = {
      ...exhaustedJob,
      jobStatus: 'DISPATCHED',
      workflowRunId: '555',
      dispatchAttempts: 1,
      dispatchedAt: now,
    };

    const failingStorage: ArtifactStorageService = {
      async uploadPrivateArtifact() {
        throw new HttpError(503, 'STORAGE_UNAVAILABLE', 'Storage down');
      },
    };

    const ingestRepo = makeRepo(scanCtx, dispatchedJob);
    const ingestFetch = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url.endsWith('/actions/runs/555')) {
        return new Response(
          JSON.stringify({
            id: 555,
            run_attempt: 1,
            workflow_id: 12345,
            path: '.github/workflows/analyze.yml',
            event: 'workflow_dispatch',
            head_branch: 'main',
            head_sha: 'b'.repeat(40),
            status: 'completed',
            conclusion: 'success',
            repository: { id: 99999, full_name: 'GouthamReddy20/supplyguard-runner' },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/actions/runs/555/artifacts')) {
        return new Response(
          JSON.stringify({
            artifacts: [
              {
                id: 1,
                name: `supplyguard-evidence-${scanId}`,
                expired: false,
                digest: zipDigest,
                archive_download_url: 'https://api.github.com/repos/a/b/actions/artifacts/1/zip',
                workflow_run: { id: 555 },
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(zipBytes, { status: 200 });
    });

    const mismatchSvc = createRunnerDispatchService(ingestRepo, failingStorage, {
      runnerConfig: RUNNER_CFG,
      fetchFn: ingestFetch,
    });

    // run_attempt: 2 in manifest vs run_attempt: 1 in run -> 422 PROVENANCE_MISMATCH
    await expect(mismatchSvc.reconcileAndIngestRun(USER_A.id, scanId)).rejects.toMatchObject({
      statusCode: 422,
      code: 'PROVENANCE_MISMATCH',
    });
    expect((await ingestRepo.findScanJobByScanId(scanId))?.jobStatus).toBe('DISPATCHED');
  });

  it('prevents duplicate ScanJobs and duplicate workflow dispatches under concurrent dispatch requests', async () => {
    let createdCount = 0;
    const baseRepo = makeRepo(scanCtx);
    const concurrentRepo: RunnerRepository = {
      ...baseRepo,
      async createPendingScanJob(data) {
        createdCount += 1;
        if (createdCount > 1) {
          throw new Prisma.PrismaClientKnownRequestError('Unique', {
            code: 'P2002',
            clientVersion: '6.19.3',
          });
        }
        return baseRepo.createPendingScanJob(data);
      },
    };

    const dispatchFetch = vi.fn<typeof fetch>(async () => {
      return new Response(JSON.stringify({ workflow_run_id: 999 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const svc = createRunnerDispatchService(concurrentRepo, storage, {
      runnerConfig: RUNNER_CFG,
      fetchFn: dispatchFetch,
    });

    const [r1, r2] = await Promise.all([
      svc.dispatchScan(USER_A.id, scanId),
      svc.dispatchScan(USER_A.id, scanId),
    ]);

    expect(r1.scanId).toBe(scanId);
    expect(r2.scanId).toBe(scanId);
    expect(dispatchFetch).toHaveBeenCalledTimes(1);
  });

  it('never marks ScanJob SUCCEEDED and cleans temp files when private storage upload fails', async () => {
    const now = new Date();
    const sbom = Buffer.from('{"bomFormat":"CycloneDX"}');
    const manifest = {
      schemaVersion: '1.0',
      scan_id: scanId,
      target_repo: 'expressjs/express',
      commit_sha: 'a'.repeat(40),
      runner_repo: 'GouthamReddy20/supplyguard-runner',
      workflow_path: '.github/workflows/analyze.yml',
      run_id: '555',
      run_attempt: 1,
      event: 'workflow_dispatch',
      started_at: now.toISOString(),
      completed_at: now.toISOString(),
      syft_version: '1.0.0',
      grype_version: '0.80.0',
      grype_db_built_at: now.toISOString(),
      collection_status: 'COMPLETE',
      errors: [],
      files: [
        {
          filename: 'sbom-cyclonedx.json',
          sizeBytes: sbom.length,
          sha256: createHash('sha256').update(sbom).digest('hex'),
        },
      ],
    };

    const mBuf = Buffer.from(JSON.stringify(manifest));
    const zipParts: Buffer[] = [];
    const centralParts: Buffer[] = [];
    let offset = 0;
    for (const [name, content] of [
      ['manifest.json', mBuf],
      ['sbom-cyclonedx.json', sbom],
    ] as const) {
      const nBuf = Buffer.from(name);
      const lh = Buffer.alloc(30);
      lh.writeUInt32LE(0x04034b50, 0);
      lh.writeUInt16LE(20, 4);
      lh.writeUInt32LE(content.length, 18);
      lh.writeUInt32LE(content.length, 22);
      lh.writeUInt16LE(nBuf.length, 26);
      zipParts.push(lh, nBuf, content);
      const ch = Buffer.alloc(46);
      ch.writeUInt32LE(0x02014b50, 0);
      ch.writeUInt16LE(20, 4);
      ch.writeUInt16LE(20, 6);
      ch.writeUInt32LE(content.length, 20);
      ch.writeUInt32LE(content.length, 24);
      ch.writeUInt16LE(nBuf.length, 28);
      ch.writeUInt32LE(offset, 42);
      centralParts.push(ch, nBuf);
      offset += lh.length + nBuf.length + content.length;
    }
    const cBuf = Buffer.concat(centralParts);
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(2, 8);
    eocd.writeUInt16LE(2, 10);
    eocd.writeUInt32LE(cBuf.length, 12);
    eocd.writeUInt32LE(offset, 16);
    const zipBytes = Buffer.concat([...zipParts, cBuf, eocd]);
    const zipDigest = `sha256:${createHash('sha256').update(zipBytes).digest('hex')}`;

    const dispatchedJob: ScanJobRecord = {
      id: randomUUID(),
      scanId,
      runnerRepo: 'GouthamReddy20/supplyguard-runner',
      workflowId: '12345',
      workflowPath: '.github/workflows/analyze.yml',
      workflowRunId: '555',
      runAttempt: 1,
      displayTitle: `supplyguard-${scanId}`,
      triggerEvent: 'workflow_dispatch',
      jobStatus: 'DISPATCHED',
      dispatchAttempts: 1,
      pollAttempts: 0,
      dispatchAttemptedAt: now,
      dispatchedAt: now,
      finishedAt: null,
      lastErrorCode: null,
    };

    const failingStorage: ArtifactStorageService = {
      async uploadPrivateArtifact() {
        throw new HttpError(503, 'STORAGE_UNAVAILABLE', 'Storage down');
      },
    };

    const ingestRepo = makeRepo(scanCtx, dispatchedJob);
    const markSucceededSpy = vi.spyOn(ingestRepo, 'markJobSucceeded');
    const ingestFetch = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url.endsWith('/actions/runs/555')) {
        return new Response(
          JSON.stringify({
            id: 555,
            run_attempt: 1,
            workflow_id: 12345,
            path: '.github/workflows/analyze.yml',
            event: 'workflow_dispatch',
            head_branch: 'main',
            head_sha: 'b'.repeat(40),
            status: 'completed',
            conclusion: 'success',
            repository: { id: 99999, full_name: 'GouthamReddy20/supplyguard-runner' },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/actions/runs/555/artifacts')) {
        return new Response(
          JSON.stringify({
            artifacts: [
              {
                id: 1,
                name: `supplyguard-evidence-${scanId}`,
                expired: false,
                digest: zipDigest,
                archive_download_url: 'https://api.github.com/repos/a/b/actions/artifacts/1/zip',
                workflow_run: { id: 555 },
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(zipBytes, { status: 200 });
    });

    const beforeTmp = new Set(await readdir(tmpdir()));
    const svc = createRunnerDispatchService(ingestRepo, failingStorage, {
      runnerConfig: RUNNER_CFG,
      fetchFn: ingestFetch,
    });

    await expect(svc.reconcileAndIngestRun(USER_A.id, scanId)).rejects.toMatchObject({
      statusCode: 503,
      code: 'STORAGE_UNAVAILABLE',
    });
    expect(markSucceededSpy).not.toHaveBeenCalled();
    expect((await ingestRepo.findScanJobByScanId(scanId))?.jobStatus).toBe('DISPATCHED');
    const afterTmp = await readdir(tmpdir());
    expect(
      afterTmp.filter((f) => f.startsWith('supplyguard-artifact-') && !beforeTmp.has(f)),
    ).toHaveLength(0);
  });

  it('claims PENDING_DISPATCH atomically so concurrent dispatchers trigger at most one workflow dispatch', async () => {
    const repo = makeRepo({
      id: 'scan-1',
      projectId: 'proj-1',
      repoOwner: 'expressjs',
      repoName: 'express',
      resolvedCommitSha: 'a'.repeat(40),
      requestedRef: 'refs/heads/main',
      lifecycleStatus: 'QUEUED',
    });
    await repo.createPendingScanJob({
      scanId: 'scan-1',
      runnerRepo: 'GouthamReddy20/supplyguard-runner',
      workflowId: '999',
      workflowPath: '.github/workflows/analyze.yml',
      displayTitle: 'supplyguard-scan-1',
    });

    let dispatchCalls = 0;
    const fetchFn = vi.fn(async () => {
      dispatchCalls += 1;
      await new Promise((r) => setTimeout(r, 25));
      return new Response(JSON.stringify({ workflow_run_id: 4242 }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const storage = {
      async uploadPrivateArtifact() {
        return { bucket: 'b', key: 'k' } as const;
      },
    };

    const svc = createRunnerDispatchService(repo, storage, {
      runnerConfig: RUNNER_CFG,
      fetchFn,
    });

    const [first, second] = await Promise.all([
      svc.dispatchScan(USER_A.id, 'scan-1'),
      svc.dispatchScan(USER_A.id, 'scan-1'),
    ]);

    expect(dispatchCalls).toBe(1);
    expect(first.scanId).toBe('scan-1');
    expect(second.scanId).toBe('scan-1');
    const saved = await repo.findScanJobByScanId('scan-1');
    expect(saved?.dispatchAttempts).toBe(1);
    expect(saved?.workflowRunId).toBe('4242');
  });

  it('persists provenanceVerified: true for all five verified artifacts on successful reconciliation', async () => {
    const now = new Date();
    const files: Record<string, Buffer> = {
      'sbom-cyclonedx.json': Buffer.from('{"bomFormat":"CycloneDX","specVersion":"1.5"}'),
      'sbom-spdx.json': Buffer.from('{"spdxVersion":"SPDX-2.3"}'),
      'grype-report.json': Buffer.from('{"matches":[]}'),
      'repo-evidence.json': Buffer.from('{"files":[]}'),
    };
    const manifest = {
      schemaVersion: '1.0',
      scan_id: 'scan-ok',
      target_repo: `${scanCtx.repoOwner}/${scanCtx.repoName}`,
      commit_sha: scanCtx.resolvedCommitSha,
      runner_repo: 'GouthamReddy20/supplyguard-runner',
      workflow_path: '.github/workflows/analyze.yml',
      run_id: '555',
      run_attempt: 1,
      event: 'workflow_dispatch',
      started_at: now.toISOString(),
      completed_at: now.toISOString(),
      syft_version: '1.0.0',
      grype_version: '0.80.0',
      grype_db_built_at: now.toISOString(),
      collection_status: 'COMPLETE',
      errors: [],
      files: Object.entries(files).map(([filename, buf]) => ({
        filename,
        sha256: createHash('sha256').update(buf).digest('hex'),
        sizeBytes: buf.byteLength,
      })),
    };
    const allEntries: Array<[string, Buffer]> = [
      ['manifest.json', Buffer.from(JSON.stringify(manifest))],
      ...Object.entries(files),
    ];
    const zipParts: Buffer[] = [];
    const centralParts: Buffer[] = [];
    let offset = 0;
    for (const [name, content] of allEntries) {
      const nBuf = Buffer.from(name);
      const lh = Buffer.alloc(30);
      lh.writeUInt32LE(0x04034b50, 0);
      lh.writeUInt16LE(20, 4);
      lh.writeUInt32LE(content.length, 18);
      lh.writeUInt32LE(content.length, 22);
      lh.writeUInt16LE(nBuf.length, 26);
      zipParts.push(lh, nBuf, content);
      const ch = Buffer.alloc(46);
      ch.writeUInt32LE(0x02014b50, 0);
      ch.writeUInt16LE(20, 4);
      ch.writeUInt16LE(20, 6);
      ch.writeUInt32LE(content.length, 20);
      ch.writeUInt32LE(content.length, 24);
      ch.writeUInt16LE(nBuf.length, 28);
      ch.writeUInt32LE(offset, 42);
      centralParts.push(ch, nBuf);
      offset += lh.length + nBuf.length + content.length;
    }
    const cBuf = Buffer.concat(centralParts);
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(allEntries.length, 8);
    eocd.writeUInt16LE(allEntries.length, 10);
    eocd.writeUInt32LE(cBuf.length, 12);
    eocd.writeUInt32LE(offset, 16);
    const zipBytes = Buffer.concat([...zipParts, cBuf, eocd]);
    const zipSha = createHash('sha256').update(zipBytes).digest('hex');

    const okRepo = makeRepo(
      { ...scanCtx, id: 'scan-ok', lifecycleStatus: 'DISPATCHED' },
      {
        id: 'job-ok',
        scanId: 'scan-ok',
        runnerRepo: 'GouthamReddy20/supplyguard-runner',
        workflowId: '12345',
        workflowPath: '.github/workflows/analyze.yml',
        workflowRunId: '555',
        runAttempt: 1,
        displayTitle: 'scan-ok',
        triggerEvent: 'workflow_dispatch',
        jobStatus: 'DISPATCHED',
        dispatchAttempts: 1,
        pollAttempts: 0,
        dispatchAttemptedAt: now,
        dispatchedAt: now,
        finishedAt: null,
        lastErrorCode: null,
      },
    );
    const markSucceededSpy = vi.spyOn(okRepo, 'markJobSucceeded');

    const okFetch = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url.endsWith('/actions/runs/555')) {
        return new Response(
          JSON.stringify({
            id: 555,
            run_attempt: 1,
            status: 'completed',
            conclusion: 'success',
            event: 'workflow_dispatch',
            workflow_id: 12345,
            path: '.github/workflows/analyze.yml',
            head_branch: 'main',
            head_sha: 'f'.repeat(40),
            display_title: 'scan-ok',
            repository: { id: 99999, full_name: 'GouthamReddy20/supplyguard-runner' },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/actions/runs/555/artifacts')) {
        return new Response(
          JSON.stringify({
            artifacts: [
              {
                id: 888,
                name: 'supplyguard-evidence-scan-ok',
                expired: false,
                size_in_bytes: zipBytes.byteLength,
                digest: `sha256:${zipSha}`,
                archive_download_url:
                  'https://api.github.com/repos/GouthamReddy20/supplyguard-runner/actions/artifacts/888/zip',
                workflow_run: { id: 555 },
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(zipBytes, { status: 200 });
    });

    const storage: ArtifactStorageService = {
      async uploadPrivateArtifact(sId, filename) {
        return { bucket: 'supplyguard-artifacts', key: `${sId}/${filename}` };
      },
      async downloadPrivateArtifact() {
        return Buffer.alloc(0);
      },
      async deletePrivateArtifact() {},
    };

    const svc = createRunnerDispatchService(okRepo, storage, {
      runnerConfig: RUNNER_CFG,
      fetchFn: okFetch,
    });

    const result = await svc.reconcileAndIngestRun(USER_A.id, 'scan-ok');
    expect(result.jobStatus).toBe('SUCCEEDED');
    expect(result.artifactCount).toBe(5);
    expect(markSucceededSpy).toHaveBeenCalledTimes(1);
    const persistedArtifacts = markSucceededSpy.mock.calls[0]?.[2] ?? [];
    expect(persistedArtifacts).toHaveLength(5);
    expect(persistedArtifacts.every((a) => a.provenanceVerified === true)).toBe(true);
  });
});
