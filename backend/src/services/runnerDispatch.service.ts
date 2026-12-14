import { rm } from 'node:fs/promises';
import type { ArtifactType, Prisma, ScanJobStatus, ScanLifecycleStatus } from '@prisma/client';
import { env } from '../config/env.js';
import { prisma } from '../lib/prisma.js';
import { HttpError } from '../middleware/errorHandler.js';
import {
  downloadAndVerifyArchiveToTemp,
  extractAndVerifyArchive,
} from './artifactIngestion.service.js';
import { defaultArtifactStorage, type ArtifactStorageService } from './storage.service.js';

export interface RunnerConfig {
  readonly owner: string;
  readonly repo: string;
  readonly repoId?: number;
  readonly workflowId: string;
  readonly workflowPath: string;
  readonly pat: string;
}

export interface DispatchScanContext {
  readonly id: string;
  readonly projectId: string;
  readonly requestedRef: string;
  readonly resolvedCommitSha: string;
  readonly lifecycleStatus: ScanLifecycleStatus;
  readonly repoOwner: string;
  readonly repoName: string;
}

export interface ScanJobRecord {
  readonly id: string;
  readonly scanId: string;
  readonly runnerRepo: string;
  readonly workflowId: string;
  readonly workflowPath: string;
  readonly workflowRunId: string | null;
  readonly runAttempt: number;
  readonly displayTitle: string;
  readonly triggerEvent: string;
  readonly jobStatus: ScanJobStatus;
  readonly dispatchAttempts: number;
  readonly pollAttempts: number;
  readonly dispatchAttemptedAt: Date | null;
  readonly dispatchedAt: Date | null;
  readonly finishedAt: Date | null;
  readonly lastErrorCode: string | null;
}

export interface RunnerRepository {
  findOwnedScan(scanId: string, ownerId: string): Promise<DispatchScanContext | null>;
  findScanJobByScanId(scanId: string): Promise<ScanJobRecord | null>;
  createPendingScanJob(data: {
    scanId: string;
    runnerRepo: string;
    workflowId: string;
    workflowPath: string;
    displayTitle: string;
  }): Promise<ScanJobRecord>;
  claimDispatchAttempt(
    jobId: string,
    expectedAttempts: number,
    attemptedAt: Date,
    leaseMs: number,
  ): Promise<boolean>;
  markDispatched(
    jobId: string,
    scanId: string,
    workflowRunId: string | null,
    dispatchedAt: Date,
  ): Promise<void>;
  markJobRunning(jobId: string, scanId: string, pollAttempts: number): Promise<void>;
  markJobSucceeded(
    jobId: string,
    scanId: string,
    artifacts: Array<{
      artifactName: string;
      artifactType: ArtifactType;
      storageBucket: string;
      storageKey: string;
      sha256: string;
      sizeBytes: number;
      provenanceVerified: boolean;
      provenanceDetails: Prisma.InputJsonValue;
    }>,
  ): Promise<void>;
  markJobFailed(
    jobId: string,
    scanId: string,
    jobStatus: 'FAILED' | 'TIMED_OUT',
    scanStatus: 'FAILED' | 'TIMED_OUT',
    errorCode: string,
    errorMessage: string,
  ): Promise<void>;
}

export interface RunnerDispatchService {
  dispatchScan(
    ownerId: string,
    scanId: string,
  ): Promise<{
    readonly scanId: string;
    readonly jobStatus: ScanJobStatus;
    readonly workflowRunId: string | null;
  }>;
  reconcileAndIngestRun(
    ownerId: string,
    scanId: string,
  ): Promise<{
    readonly scanId: string;
    readonly jobStatus: ScanJobStatus;
    readonly artifactCount: number;
  }>;
}

const GITHUB_API_BASE = 'https://api.github.com';
const MAX_DISPATCH_ATTEMPTS = 2;

export function getRunnerConfigFromEnv(): RunnerConfig | null {
  if (!env.runnerOwner || !env.runnerRepo || !env.runnerWorkflowId || !env.githubRunnerPat) {
    return null;
  }
  return {
    owner: env.runnerOwner,
    repo: env.runnerRepo,
    repoId: env.runnerRepoId,
    workflowId: env.runnerWorkflowId,
    workflowPath: env.runnerWorkflowPath,
    pat: env.githubRunnerPat,
  };
}

interface GitHubRunPayload {
  readonly id?: unknown;
  readonly run_attempt?: unknown;
  readonly workflow_id?: unknown;
  readonly path?: unknown;
  readonly event?: unknown;
  readonly head_branch?: unknown;
  readonly head_sha?: unknown;
  readonly display_title?: unknown;
  readonly status?: unknown;
  readonly conclusion?: unknown;
  readonly created_at?: unknown;
  readonly repository?: {
    readonly id?: unknown;
    readonly full_name?: unknown;
  };
}

function assertRunProvenance(
  run: GitHubRunPayload,
  config: RunnerConfig,
  expectedRunId?: string,
): {
  runId: string;
  runAttempt: number;
  runnerHeadSha: string;
  status: string;
  conclusion: string | null;
} {
  const expectedFullName = `${config.owner}/${config.repo}`.toLowerCase();
  if (
    typeof run.repository?.full_name !== 'string' ||
    run.repository.full_name.toLowerCase() !== expectedFullName
  ) {
    throw new HttpError(
      422,
      'PROVENANCE_MISMATCH',
      'Workflow run repository does not match trusted runner.',
    );
  }

  if (config.repoId !== undefined && Number(run.repository?.id) !== config.repoId) {
    throw new HttpError(422, 'PROVENANCE_MISMATCH', 'Workflow run numeric repository ID mismatch.');
  }

  if (String(run.workflow_id) !== String(config.workflowId) || run.path !== config.workflowPath) {
    throw new HttpError(
      422,
      'PROVENANCE_MISMATCH',
      'Workflow ID or path does not match trusted workflow.',
    );
  }

  if (run.event !== 'workflow_dispatch' || run.head_branch !== 'main') {
    throw new HttpError(422, 'PROVENANCE_MISMATCH', 'Workflow run event or branch is not trusted.');
  }

  const runId = String(run.id ?? '');
  if (!runId || (expectedRunId && runId !== expectedRunId)) {
    throw new HttpError(422, 'PROVENANCE_MISMATCH', 'Workflow run ID mismatch.');
  }

  if (typeof run.head_sha !== 'string' || !/^[0-9a-f]{40}$/i.test(run.head_sha)) {
    throw new HttpError(422, 'PROVENANCE_MISMATCH', 'Workflow run head_sha is invalid.');
  }

  return {
    runId,
    runAttempt: Number(run.run_attempt ?? 1),
    runnerHeadSha: run.head_sha.toLowerCase(),
    status: String(run.status ?? ''),
    conclusion: typeof run.conclusion === 'string' ? run.conclusion : null,
  };
}

export function createRunnerDispatchService(
  repo: RunnerRepository,
  storage: ArtifactStorageService = defaultArtifactStorage,
  options: {
    readonly runnerConfig?: RunnerConfig | null;
    readonly fetchFn?: typeof fetch;
  } = {},
): RunnerDispatchService {
  const fetchFn = options.fetchFn ?? fetch;

  function requireConfig(): RunnerConfig {
    const cfg =
      options.runnerConfig !== undefined ? options.runnerConfig : getRunnerConfigFromEnv();
    if (!cfg) {
      throw new HttpError(
        503,
        'RUNNER_NOT_CONFIGURED',
        'Trusted GitHub Actions runner is not configured.',
      );
    }
    return cfg;
  }

  async function githubRequest(
    path: string,
    cfg: RunnerConfig,
    init: RequestInit = {},
  ): Promise<Response> {
    return fetchFn(`${GITHUB_API_BASE}${path}`, {
      ...init,
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
      headers: {
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'SupplyGuard-Capstone/0.1',
        Authorization: `Bearer ${cfg.pat}`,
        ...(init.headers as Record<string, string> | undefined),
      },
    });
  }

  async function correlateRun(
    cfg: RunnerConfig,
    scanId: string,
    windowStart: Date,
  ): Promise<string | null> {
    const expectedTitle = `supplyguard-${scanId}`;
    const minMs = windowStart.getTime() - 5_000;
    const maxMs = windowStart.getTime() + 120_000;

    const res = await githubRequest(
      `/repos/${encodeURIComponent(cfg.owner)}/${encodeURIComponent(cfg.repo)}/actions/workflows/${encodeURIComponent(cfg.workflowId)}/runs?event=workflow_dispatch&branch=main&per_page=30`,
      cfg,
    );
    if (!res.ok) {
      throw new HttpError(503, 'GITHUB_UNAVAILABLE', 'Failed to query runner workflow runs.');
    }
    const data = (await res.json()) as { workflow_runs?: GitHubRunPayload[] };
    const candidates = (data.workflow_runs ?? []).filter((run) => {
      if (run.display_title !== expectedTitle) return false;
      if (run.event !== 'workflow_dispatch' || run.head_branch !== 'main') return false;
      if (run.path !== cfg.workflowPath || String(run.workflow_id) !== String(cfg.workflowId))
        return false;
      if (cfg.repoId !== undefined && Number(run.repository?.id) !== cfg.repoId) return false;
      const createdMs = typeof run.created_at === 'string' ? Date.parse(run.created_at) : NaN;
      return !Number.isNaN(createdMs) && createdMs >= minMs && createdMs <= maxMs;
    });

    if (candidates.length > 1) {
      throw new HttpError(
        409,
        'AMBIGUOUS_WORKFLOW_RUN',
        'Multiple candidate workflow runs matched this scan; refusing ambiguous correlation.',
      );
    }
    return candidates[0] ? String(candidates[0].id) : null;
  }

  return {
    async dispatchScan(ownerId, scanId) {
      const cfg = requireConfig();
      const scan = await repo.findOwnedScan(scanId, ownerId);
      if (!scan) {
        throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
      }

      const runnerRepoFullName = `${cfg.owner}/${cfg.repo}`;
      let job = await repo.findScanJobByScanId(scan.id);
      if (!job) {
        try {
          job = await repo.createPendingScanJob({
            scanId: scan.id,
            runnerRepo: runnerRepoFullName,
            workflowId: cfg.workflowId,
            workflowPath: cfg.workflowPath,
            displayTitle: `supplyguard-${scan.id}`,
          });
        } catch (err) {
          const code =
            typeof err === 'object' && err !== null && 'code' in err
              ? (err as { code?: unknown }).code
              : undefined;
          if (code === 'P2002') {
            const existingJob = await repo.findScanJobByScanId(scan.id);
            if (existingJob) {
              return {
                scanId: scan.id,
                jobStatus: existingJob.jobStatus,
                workflowRunId: existingJob.workflowRunId,
              };
            }
          }
          throw err;
        }
      }

      // Crash-recovery reconciliation: if a previous dispatch attempt happened, check GitHub first
      if (
        job.jobStatus === 'PENDING_DISPATCH' &&
        job.dispatchAttemptedAt !== null &&
        !job.workflowRunId
      ) {
        const reconciledRunId = await correlateRun(cfg, scan.id, job.dispatchAttemptedAt);
        if (reconciledRunId) {
          await repo.markDispatched(job.id, scan.id, reconciledRunId, job.dispatchAttemptedAt);
          return { scanId: scan.id, jobStatus: 'DISPATCHED', workflowRunId: reconciledRunId };
        }
      }

      if (job.jobStatus !== 'PENDING_DISPATCH') {
        return { scanId: scan.id, jobStatus: job.jobStatus, workflowRunId: job.workflowRunId };
      }

      if (job.dispatchAttempts >= MAX_DISPATCH_ATTEMPTS) {
        await repo.markJobFailed(
          job.id,
          scan.id,
          'FAILED',
          'FAILED',
          'DISPATCH_RETRY_EXHAUSTED',
          'Maximum workflow dispatch attempts exceeded.',
        );
        throw new HttpError(
          503,
          'DISPATCH_RETRY_EXHAUSTED',
          'Maximum workflow dispatch attempts exceeded.',
        );
      }

      const attemptTime = new Date();
      const claimed = await repo.claimDispatchAttempt(
        job.id,
        job.dispatchAttempts,
        attemptTime,
        30_000,
      );
      if (!claimed) {
        const latestJob = await repo.findScanJobByScanId(scan.id);
        return {
          scanId: scan.id,
          jobStatus: latestJob?.jobStatus ?? job.jobStatus,
          workflowRunId: latestJob?.workflowRunId ?? job.workflowRunId,
        };
      }

      const dispatchRes = await githubRequest(
        `/repos/${encodeURIComponent(cfg.owner)}/${encodeURIComponent(cfg.repo)}/actions/workflows/${encodeURIComponent(cfg.workflowId)}/dispatches`,
        cfg,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ref: 'main',
            return_run_details: true,
            inputs: {
              scan_id: scan.id,
              target_repo: `${scan.repoOwner}/${scan.repoName}`,
              commit_sha: scan.resolvedCommitSha,
            },
          }),
        },
      );

      let workflowRunId: string | null = null;
      if (dispatchRes.status === 200) {
        const body = (await dispatchRes.json().catch(() => ({}))) as { workflow_run_id?: unknown };
        if (body.workflow_run_id !== undefined && body.workflow_run_id !== null) {
          workflowRunId = String(body.workflow_run_id);
        }
      } else if (dispatchRes.status !== 204) {
        throw new HttpError(503, 'GITHUB_UNAVAILABLE', 'GitHub rejected workflow dispatch.');
      }

      await repo.markDispatched(job.id, scan.id, workflowRunId, attemptTime);
      return { scanId: scan.id, jobStatus: 'DISPATCHED', workflowRunId };
    },

    async reconcileAndIngestRun(ownerId, scanId) {
      const cfg = requireConfig();
      const scan = await repo.findOwnedScan(scanId, ownerId);
      if (!scan) {
        throw new HttpError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
      }

      const job = await repo.findScanJobByScanId(scan.id);
      if (!job) {
        throw new HttpError(404, 'SCAN_JOB_NOT_FOUND', 'ScanJob has not been dispatched.');
      }

      let runId = job.workflowRunId;
      if (!runId) {
        runId = await correlateRun(
          cfg,
          scan.id,
          job.dispatchedAt ?? job.dispatchAttemptedAt ?? new Date(),
        );
        if (!runId) {
          return { scanId: scan.id, jobStatus: job.jobStatus, artifactCount: 0 };
        }
        await repo.markDispatched(job.id, scan.id, runId, job.dispatchedAt ?? new Date());
      }

      const runRes = await githubRequest(
        `/repos/${encodeURIComponent(cfg.owner)}/${encodeURIComponent(cfg.repo)}/actions/runs/${encodeURIComponent(runId)}`,
        cfg,
      );
      if (!runRes.ok) {
        throw new HttpError(503, 'GITHUB_UNAVAILABLE', 'Failed to retrieve workflow run details.');
      }
      const runPayload = (await runRes.json()) as GitHubRunPayload;
      const verifiedRun = assertRunProvenance(runPayload, cfg, runId);

      if (verifiedRun.status !== 'completed') {
        await repo.markJobRunning(job.id, scan.id, job.pollAttempts + 1);
        return { scanId: scan.id, jobStatus: 'RUNNING', artifactCount: 0 };
      }

      if (verifiedRun.conclusion !== 'success') {
        await repo.markJobFailed(
          job.id,
          scan.id,
          'FAILED',
          'FAILED',
          'WORKFLOW_FAILED',
          `Trusted runner workflow concluded with "${verifiedRun.conclusion ?? 'unknown'}".`,
        );
        throw new HttpError(422, 'WORKFLOW_FAILED', 'Runner workflow failed.');
      }

      const artifactsRes = await githubRequest(
        `/repos/${encodeURIComponent(cfg.owner)}/${encodeURIComponent(cfg.repo)}/actions/runs/${encodeURIComponent(runId)}/artifacts`,
        cfg,
      );
      if (!artifactsRes.ok) {
        throw new HttpError(503, 'GITHUB_UNAVAILABLE', 'Failed to list workflow run artifacts.');
      }
      const artifactsBody = (await artifactsRes.json()) as {
        artifacts?: Array<{
          id?: unknown;
          name?: unknown;
          expired?: unknown;
          digest?: unknown;
          archive_download_url?: unknown;
          workflow_run?: { id?: unknown };
        }>;
      };

      const expectedArtifactName = `supplyguard-evidence-${scan.id}`;
      const matched = (artifactsBody.artifacts ?? []).filter(
        (a) =>
          a.name === expectedArtifactName &&
          a.expired !== true &&
          String(a.workflow_run?.id) === runId,
      );
      if (matched.length !== 1 || typeof matched[0]?.archive_download_url !== 'string') {
        await repo.markJobFailed(
          job.id,
          scan.id,
          'FAILED',
          'FAILED',
          'ARTIFACT_NOT_FOUND',
          'Expected scan evidence artifact was missing or ambiguous.',
        );
        throw new HttpError(
          422,
          'ARTIFACT_NOT_FOUND',
          'Expected scan evidence artifact was missing.',
        );
      }

      const artifact = matched[0];
      let tempPath: string | null = null;
      try {
        const downloaded = await downloadAndVerifyArchiveToTemp({
          downloadUrl: artifact.archive_download_url as string,
          pat: cfg.pat,
          expectedDigest: typeof artifact.digest === 'string' ? artifact.digest : null,
          fetchFn,
        });
        tempPath = downloaded.tempPath;

        const { manifest, files } = await extractAndVerifyArchive(tempPath, {
          scanId: scan.id,
          targetRepo: `${scan.repoOwner}/${scan.repoName}`,
          commitSha: scan.resolvedCommitSha,
          runnerRepo: `${cfg.owner}/${cfg.repo}`,
          workflowPath: cfg.workflowPath,
          runId,
          runAttempt: verifiedRun.runAttempt,
        });

        if (manifest.collection_status !== 'COMPLETE') {
          await repo.markJobFailed(
            job.id,
            scan.id,
            'FAILED',
            'FAILED',
            'COLLECTION_INCOMPLETE',
            `Runner collection_status was "${manifest.collection_status}".`,
          );
          throw new HttpError(
            422,
            'COLLECTION_INCOMPLETE',
            'Evidence collection did not complete cleanly.',
          );
        }

        const storedArtifacts = [];
        for (const file of files) {
          const uploaded = await storage.uploadPrivateArtifact(
            scan.id,
            file.filename,
            file.content,
          );
          storedArtifacts.push({
            artifactName: file.filename,
            artifactType: file.artifactType,
            storageBucket: uploaded.bucket,
            storageKey: uploaded.key,
            sha256: file.sha256,
            sizeBytes: file.sizeBytes,
            provenanceVerified: true,
            provenanceDetails: {
              runId,
              runAttempt: verifiedRun.runAttempt,
              runnerHeadSha: verifiedRun.runnerHeadSha,
              archiveSha256: downloaded.archiveSha256,
            } satisfies Prisma.InputJsonValue,
          });
        }

        await repo.markJobSucceeded(job.id, scan.id, storedArtifacts);
        return { scanId: scan.id, jobStatus: 'SUCCEEDED', artifactCount: storedArtifacts.length };
      } finally {
        if (tempPath) {
          await rm(tempPath, { force: true }).catch(() => {});
        }
      }
    },
  };
}

export const prismaRunnerRepository: RunnerRepository = {
  async findOwnedScan(scanId, ownerId) {
    const row = await prisma.scan.findFirst({
      where: { id: scanId, project: { ownerId } },
      include: { project: { select: { repoOwner: true, repoName: true } } },
    });
    if (!row) return null;
    return {
      id: row.id,
      projectId: row.projectId,
      requestedRef: row.requestedRef,
      resolvedCommitSha: row.resolvedCommitSha,
      lifecycleStatus: row.lifecycleStatus,
      repoOwner: row.project.repoOwner,
      repoName: row.project.repoName,
    };
  },
  findScanJobByScanId(scanId) {
    return prisma.scanJob.findUnique({ where: { scanId } });
  },
  createPendingScanJob(data) {
    return prisma.scanJob.create({ data });
  },
  async claimDispatchAttempt(jobId, expectedAttempts, attemptedAt, leaseMs) {
    const staleBefore = new Date(attemptedAt.getTime() - leaseMs);
    const result = await prisma.scanJob.updateMany({
      where: {
        id: jobId,
        jobStatus: 'PENDING_DISPATCH',
        dispatchAttempts: expectedAttempts,
        OR: [{ dispatchAttemptedAt: null }, { dispatchAttemptedAt: { lt: staleBefore } }],
      },
      data: {
        dispatchAttempts: expectedAttempts + 1,
        dispatchAttemptedAt: attemptedAt,
      },
    });
    return result.count === 1;
  },
  async markDispatched(jobId, scanId, workflowRunId, dispatchedAt) {
    await prisma.$transaction([
      prisma.scanJob.update({
        where: { id: jobId },
        data: { jobStatus: 'DISPATCHED', workflowRunId, dispatchedAt },
      }),
      prisma.scan.update({
        where: { id: scanId },
        data: { lifecycleStatus: 'DISPATCHED', startedAt: dispatchedAt },
      }),
    ]);
  },
  async markJobRunning(jobId, scanId, pollAttempts) {
    await prisma.$transaction([
      prisma.scanJob.update({
        where: { id: jobId },
        data: { jobStatus: 'RUNNING', pollAttempts },
      }),
      prisma.scan.update({
        where: { id: scanId },
        data: { lifecycleStatus: 'RUNNING' },
      }),
    ]);
  },
  async markJobSucceeded(jobId, scanId, artifacts) {
    const finishedAt = new Date();
    await prisma.$transaction([
      prisma.scanArtifact.createMany({
        data: artifacts.map((a) => ({ ...a, scanId, scanJobId: jobId })),
        skipDuplicates: true,
      }),
      prisma.scanJob.update({
        where: { id: jobId },
        data: { jobStatus: 'SUCCEEDED', finishedAt },
      }),
      prisma.scan.update({
        where: { id: scanId },
        data: { lifecycleStatus: 'COLLECTING_RESULTS' },
      }),
    ]);
  },
  async markJobFailed(jobId, scanId, jobStatus, scanStatus, errorCode, errorMessage) {
    const finishedAt = new Date();
    await prisma.$transaction([
      prisma.scanJob.update({
        where: { id: jobId },
        data: { jobStatus, finishedAt, lastErrorCode: errorCode },
      }),
      prisma.scan.update({
        where: { id: scanId },
        data: { lifecycleStatus: scanStatus, errorCode, errorMessage, completedAt: finishedAt },
      }),
    ]);
  },
};

export const defaultRunnerDispatchService: RunnerDispatchService =
  createRunnerDispatchService(prismaRunnerRepository);
