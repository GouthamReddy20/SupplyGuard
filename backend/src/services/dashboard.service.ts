import type { AssuranceOutcome, ScanLifecycleStatus, VulnerabilitySeverity } from '@prisma/client';
import { prisma } from '../lib/prisma.js';
import { defaultAssuranceService, type AssuranceService } from './assurance.service.js';

export const DASHBOARD_MAX_PROJECTS = 50;
export const DASHBOARD_CURRENTNESS_CONCURRENCY = 5;
export const DASHBOARD_EXECUTION_BUDGET_MS = 10_000;
export const DASHBOARD_RESPONSE_DEADLINE_MS = 12_000;
export const DASHBOARD_MAX_VULN_ROWS = 50_000;

export interface DashboardRecentScanDto {
  readonly projectId: string;
  readonly projectName: string;
  readonly repoOwner: string;
  readonly repoName: string;
  readonly scanId: string;
  readonly resolvedCommitSha: string;
  readonly lifecycleStatus: ScanLifecycleStatus;
  readonly scanCreatedAt: string;
  readonly latestDecisionOutcome: AssuranceOutcome | null;
  readonly latestAttemptStatus: 'RUNNING' | 'SUCCEEDED' | 'FAILED' | null;
  readonly isCurrent: boolean;
  readonly currentnessStatus: 'CURRENT' | 'STALE' | 'UNAVAILABLE' | 'UNEVALUATED';
}

export interface DashboardOverviewDto {
  readonly coverage: {
    readonly totalOwnedProjects: number;
    readonly evaluatedProjectCount: number;
    readonly truncated: boolean;
    readonly maxProjects: number;
  };
  readonly assuranceBreakdown: {
    readonly currentPassCount: number;
    readonly currentWarnCount: number;
    readonly currentBlockCount: number;
    readonly staleCount: number;
    readonly currentnessUnavailableCount: number;
    readonly unevaluatedCount: number;
  };
  readonly vulnerabilitySummary: {
    readonly scope: 'LATEST_SCAN_PER_EVALUATED_PROJECT';
    readonly coverageStatus: 'COMPLETE' | 'PARTIAL_TRUNCATED';
    readonly truncated: boolean;
    readonly maxFindingRecords: number;
    readonly distinctAdvisoryCount: number;
    readonly distinctVulnPkgVersionCount: number;
    readonly affectedComponentRecordCount: number;
    readonly bySeverity: Readonly<Record<VulnerabilitySeverity, number>>;
    readonly staleOrIncompleteScanCount: number;
  };
  readonly currentnessEvaluation: {
    readonly schedulingCutoffMs: number;
    readonly responseDeadlineMs: number;
    readonly maxConcurrency: number;
    readonly timedOut: boolean;
    readonly incompleteCount: number;
  };
  readonly recentScans: readonly DashboardRecentScanDto[];
}

export interface DashboardService {
  getOverview(ownerId: string): Promise<DashboardOverviewDto>;
}

export function createDashboardService(
  assuranceService: AssuranceService = defaultAssuranceService,
): DashboardService {
  return {
    async getOverview(ownerId) {
      const startedMs = Date.now();

      const [totalOwnedProjects, projects] = await Promise.all([
        prisma.project.count({ where: { ownerId } }),
        prisma.project.findMany({
          where: { ownerId },
          orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
          take: DASHBOARD_MAX_PROJECTS,
          include: {
            scans: {
              orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
              take: 1,
              include: {
                assuranceDecisions: {
                  orderBy: [{ startedAt: 'desc' }, { id: 'desc' }],
                  take: 5,
                  select: {
                    id: true,
                    status: true,
                    decisionOutcome: true,
                    evidenceFingerprint: true,
                    rationale: true,
                    finishedAt: true,
                    startedAt: true,
                  },
                },
                phase8Runs: {
                  where: { analyzerType: 'VULNERABILITY' },
                  orderBy: [{ startedAt: 'desc' }, { id: 'desc' }],
                  take: 5,
                  select: {
                    id: true,
                    status: true,
                  },
                },
              },
            },
          },
        }),
      ]);

      const breakdown = {
        currentPassCount: 0,
        currentWarnCount: 0,
        currentBlockCount: 0,
        staleCount: 0,
        currentnessUnavailableCount: 0,
        unevaluatedCount: 0,
      };

      const latestVulnRunIds: string[] = [];
      let staleOrIncompleteVulnScanCount = 0;

      interface PendingCheck {
        readonly projectIndex: number;
        readonly scanId: string;
        readonly latestSucc: {
          id: string;
          decisionOutcome: AssuranceOutcome | null;
          evidenceFingerprint: string | null;
          rationale: unknown;
        };
      }

      const pendingChecks: PendingCheck[] = [];
      const recentScans: DashboardRecentScanDto[] = [];

      projects.forEach((p, idx) => {
        const latestScan = p.scans[0] ?? null;
        if (!latestScan) {
          breakdown.unevaluatedCount += 1;
          staleOrIncompleteVulnScanCount += 1;
          return;
        }

        const latestOverallAttempt = latestScan.assuranceDecisions[0] ?? null;
        const succeeded = latestScan.assuranceDecisions
          .filter((d) => d.status === 'SUCCEEDED')
          .sort((a, b) => {
            const ft = (b.finishedAt?.getTime() ?? 0) - (a.finishedAt?.getTime() ?? 0);
            return ft !== 0 ? ft : b.id.localeCompare(a.id);
          });
        const latestSucc = succeeded[0] ?? null;

        const latestVulnOverall = latestScan.phase8Runs[0] ?? null;
        const latestVulnSucc = latestScan.phase8Runs.find(
          (r) => r.status === 'SUCCEEDED_WITH_FINDINGS' || r.status === 'SUCCEEDED_ZERO_FINDINGS',
        );
        if (latestVulnSucc) {
          latestVulnRunIds.push(latestVulnSucc.id);
        }
        if (!latestVulnOverall || !latestVulnSucc || latestVulnOverall.id !== latestVulnSucc.id) {
          staleOrIncompleteVulnScanCount += 1;
        }

        if (!latestSucc || !latestSucc.decisionOutcome) {
          breakdown.unevaluatedCount += 1;
          recentScans.push({
            projectId: p.id,
            projectName: p.name,
            repoOwner: p.repoOwner,
            repoName: p.repoName,
            scanId: latestScan.id,
            resolvedCommitSha: latestScan.resolvedCommitSha,
            lifecycleStatus: latestScan.lifecycleStatus,
            scanCreatedAt: latestScan.createdAt.toISOString(),
            latestDecisionOutcome: null,
            latestAttemptStatus: latestOverallAttempt?.status ?? null,
            isCurrent: false,
            currentnessStatus: 'UNEVALUATED',
          });
          return;
        }

        const slotIdx = recentScans.length;
        recentScans.push({
          projectId: p.id,
          projectName: p.name,
          repoOwner: p.repoOwner,
          repoName: p.repoName,
          scanId: latestScan.id,
          resolvedCommitSha: latestScan.resolvedCommitSha,
          lifecycleStatus: latestScan.lifecycleStatus,
          scanCreatedAt: latestScan.createdAt.toISOString(),
          latestDecisionOutcome: latestSucc.decisionOutcome,
          latestAttemptStatus: latestOverallAttempt?.status ?? null,
          isCurrent: false,
          currentnessStatus: 'UNAVAILABLE',
        });
        pendingChecks.push({ projectIndex: slotIdx, scanId: latestScan.id, latestSucc });
        void idx;
      });

      // Bounded concurrency (max 5) + 10s scheduling cutoff + 12s response deadline
      let cursor = 0;
      let deadlineReached = false;
      const completedIndices = new Set<number>();
      const requestAbort = new AbortController();

      const runWorker = async () => {
        while (cursor < pendingChecks.length) {
          const item = pendingChecks[cursor++];
          if (!item) break;
          if (deadlineReached || Date.now() - startedMs > DASHBOARD_EXECUTION_BUDGET_MS) {
            if (!deadlineReached) {
              completedIndices.add(item.projectIndex);
              breakdown.currentnessUnavailableCount += 1;
            }
            continue;
          }
          try {
            const check = assuranceService.checkDecisionCurrentness
              ? await assuranceService.checkDecisionCurrentness(
                  ownerId,
                  item.scanId,
                  item.latestSucc,
                  requestAbort.signal,
                )
              : { isCurrent: false, staleReasons: ['CURRENTNESS_CHECK_UNAVAILABLE'] };

            if (deadlineReached) continue;
            completedIndices.add(item.projectIndex);

            if (check.staleReasons.includes('CURRENTNESS_CHECK_UNAVAILABLE')) {
              breakdown.currentnessUnavailableCount += 1;
            } else if (!check.isCurrent) {
              breakdown.staleCount += 1;
              recentScans[item.projectIndex] = {
                ...recentScans[item.projectIndex]!,
                isCurrent: false,
                currentnessStatus: 'STALE',
              };
            } else {
              recentScans[item.projectIndex] = {
                ...recentScans[item.projectIndex]!,
                isCurrent: true,
                currentnessStatus: 'CURRENT',
              };
              if (item.latestSucc.decisionOutcome === 'PASS') breakdown.currentPassCount += 1;
              else if (item.latestSucc.decisionOutcome === 'WARN') breakdown.currentWarnCount += 1;
              else breakdown.currentBlockCount += 1;
            }
          } catch {
            if (!deadlineReached) {
              completedIndices.add(item.projectIndex);
              breakdown.currentnessUnavailableCount += 1;
            }
          }
        }
      };

      const workerCount = Math.min(DASHBOARD_CURRENTNESS_CONCURRENCY, pendingChecks.length);
      if (workerCount > 0) {
        const workersPromise = Promise.all(Array.from({ length: workerCount }, () => runWorker()));
        // Prevent unhandled rejections if workers settle after response deadline
        workersPromise.catch(() => undefined);

        let deadlineTimer: ReturnType<typeof setTimeout> | undefined;
        await Promise.race([
          workersPromise,
          new Promise<void>((resolve) => {
            deadlineTimer = setTimeout(() => {
              deadlineReached = true;
              requestAbort.abort();
              resolve();
            }, DASHBOARD_RESPONSE_DEADLINE_MS);
          }),
        ]);
        if (deadlineTimer !== undefined) {
          clearTimeout(deadlineTimer);
        }

        if (deadlineReached) {
          for (const item of pendingChecks) {
            if (!completedIndices.has(item.projectIndex)) {
              breakdown.currentnessUnavailableCount += 1;
            }
          }
        }
      }

      // Globally deduplicated vulnerability metrics across latest scan per evaluated project
      const advisorySet = new Set<string>();
      const pkgVersionSeverity = new Map<string, VulnerabilitySeverity>();
      let affectedComponentRecordCount = 0;
      let vulnTruncated = false;
      const bySeverity: Record<VulnerabilitySeverity, number> = {
        CRITICAL: 0,
        HIGH: 0,
        MEDIUM: 0,
        LOW: 0,
        UNKNOWN: 0,
      };

      if (latestVulnRunIds.length > 0) {
        const rawFindings = await prisma.vulnerabilityFinding.findMany({
          where: { analysisRunId: { in: latestVulnRunIds } },
          orderBy: [{ id: 'asc' }],
          select: {
            primaryVulnId: true,
            vulnNamespace: true,
            matchGroupKey: true,
            severity: true,
          },
          take: DASHBOARD_MAX_VULN_ROWS + 1,
        });
        vulnTruncated = rawFindings.length > DASHBOARD_MAX_VULN_ROWS;
        const findings = vulnTruncated
          ? rawFindings.slice(0, DASHBOARD_MAX_VULN_ROWS)
          : rawFindings;
        affectedComponentRecordCount = findings.length;
        for (const f of findings) {
          advisorySet.add(`${f.vulnNamespace ?? ''}:${f.primaryVulnId}`);
          if (!pkgVersionSeverity.has(f.matchGroupKey)) {
            pkgVersionSeverity.set(f.matchGroupKey, f.severity);
          }
        }
        for (const sev of pkgVersionSeverity.values()) {
          bySeverity[sev] += 1;
        }
      }

      return {
        coverage: {
          totalOwnedProjects,
          evaluatedProjectCount: projects.length,
          truncated: totalOwnedProjects > DASHBOARD_MAX_PROJECTS,
          maxProjects: DASHBOARD_MAX_PROJECTS,
        },
        assuranceBreakdown: breakdown,
        vulnerabilitySummary: {
          scope: 'LATEST_SCAN_PER_EVALUATED_PROJECT',
          coverageStatus: vulnTruncated ? 'PARTIAL_TRUNCATED' : 'COMPLETE',
          truncated: vulnTruncated,
          maxFindingRecords: DASHBOARD_MAX_VULN_ROWS,
          distinctAdvisoryCount: advisorySet.size,
          distinctVulnPkgVersionCount: pkgVersionSeverity.size,
          affectedComponentRecordCount,
          bySeverity,
          staleOrIncompleteScanCount: staleOrIncompleteVulnScanCount,
        },
        currentnessEvaluation: {
          schedulingCutoffMs: DASHBOARD_EXECUTION_BUDGET_MS,
          responseDeadlineMs: DASHBOARD_RESPONSE_DEADLINE_MS,
          maxConcurrency: DASHBOARD_CURRENTNESS_CONCURRENCY,
          timedOut: deadlineReached || Date.now() - startedMs > DASHBOARD_EXECUTION_BUDGET_MS,
          incompleteCount: breakdown.currentnessUnavailableCount,
        },
        recentScans: recentScans.slice(0, 15),
      };
    },
  };
}

export const defaultDashboardService: DashboardService = createDashboardService();
