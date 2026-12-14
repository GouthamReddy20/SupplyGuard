import { afterEach, describe, expect, it, vi } from 'vitest';
import { prisma } from '../lib/prisma.js';
import { createQualityAnalysisService } from '../services/qualityAnalysis.service.js';
import { createRunnerDispatchService } from '../services/runnerDispatch.service.js';

describe('Phase 11 Concurrency & Failure Recovery Tests (Fault-Injected)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('prevents duplicate runner dispatch via atomic claimDispatchAttempt and supports reconciliation idempotency', async () => {
    let claimed = false;
    const jobStub = {
      id: 'job-1',
      scanId: 'scan-1',
      runnerRepo: 'GouthamReddy20/supplyguard-runner',
      workflowId: '449478063',
      workflowPath: '.github/workflows/analyze.yml',
      workflowRunId: null,
      runAttempt: 1,
      displayTitle: 'supplyguard-scan-1',
      triggerEvent: 'workflow_dispatch',
      jobStatus: 'PENDING_DISPATCH' as const,
      dispatchAttempts: 0,
      pollAttempts: 0,
      dispatchAttemptedAt: null,
      dispatchedAt: null,
      finishedAt: null,
      lastErrorCode: null,
    };
    let postDispatches = 0;
    const svc = createRunnerDispatchService(
      {
        findOwnedScan: vi.fn(async () => ({
          id: 'scan-1',
          projectId: 'proj-1',
          requestedRef: 'main',
          resolvedCommitSha: 'a'.repeat(40),
          lifecycleStatus: 'QUEUED',
          repoOwner: 'octocat',
          repoName: 'Hello-World',
        })),
        findScanJobByScanId: vi.fn(async () => jobStub),
        createPendingScanJob: vi.fn(async () => jobStub),
        claimDispatchAttempt: vi.fn(async () => {
          if (claimed) return false;
          claimed = true;
          return true;
        }),
        markDispatched: vi.fn(async () => undefined),
        markJobFailed: vi.fn(async () => undefined),
        markJobRunning: vi.fn(async () => undefined),
        markJobSucceeded: vi.fn(async () => undefined),
      } as never,
      undefined,
      {
        runnerConfig: {
          owner: 'GouthamReddy20',
          repo: 'supplyguard-runner',
          repoId: 1,
          workflowId: '449478063',
          workflowPath: '.github/workflows/analyze.yml',
          pat: 'pat',
        },
        fetchFn: vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
          const url = String(input);
          if (init?.method === 'POST' || url.includes('/dispatches')) {
            postDispatches += 1;
            return new Response(null, { status: 204 });
          }
          return new Response(
            JSON.stringify({
              workflow_runs: [
                {
                  id: 9001,
                  run_attempt: 1,
                  status: 'queued',
                  conclusion: null,
                  event: 'workflow_dispatch',
                  path: '.github/workflows/analyze.yml',
                  display_title: 'supplyguard-scan-1',
                  created_at: new Date().toISOString(),
                },
              ],
            }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          );
        }) as typeof fetch,
      },
    );

    const [r1, r2] = await Promise.allSettled([
      svc.dispatchScan('user-1', 'scan-1'),
      svc.dispatchScan('user-1', 'scan-1'),
    ]);
    expect(r1.status).toBe('fulfilled');
    expect(r2.status).toBe('fulfilled');
    expect(postDispatches).toBe(1);
  });

  it('records FAILED quality run and surfaces safe sanitized error without masking prior results on tx rollback', async () => {
    vi.spyOn(prisma.scan, 'findFirst').mockResolvedValue({
      id: 'scan-1',
      sboms: [
        {
          id: 'sbom-1',
          format: 'CYCLONEDX',
          sha256: 'a'.repeat(64),
          componentCount: 1,
          edgeCount: 0,
          rawMetadata: {},
          toolName: 'syft',
        },
      ],
    } as never);
    const runCreate = vi.fn(async () => ({ id: 'qrun-1' }));
    const runUpdate = vi.fn(async () => ({ id: 'qrun-1' }));
    vi.spyOn(prisma.qualityAnalysisRun, 'create').mockImplementation(runCreate as never);
    vi.spyOn(prisma.qualityAnalysisRun, 'update').mockImplementation(runUpdate as never);

    vi.spyOn(prisma, '$transaction').mockRejectedValue(
      new Error('P2028: Transaction already closed'),
    );

    const svc = createQualityAnalysisService();
    const res = await svc.analyzeScanQuality('user-1', 'scan-1');
    expect(res.results[0]).toMatchObject({
      sbomArtifactId: 'sbom-1',
      status: 'FAILED',
      errorCode: 'QUALITY_ANALYSIS_FAILED',
      errorMessage: 'Quality analysis failed.',
    });
    expect(runUpdate).toHaveBeenCalledWith(
      expect.objectContaining({
        data: expect.objectContaining({ status: 'FAILED', errorCode: 'QUALITY_ANALYSIS_FAILED' }),
      }),
    );
  });
});
