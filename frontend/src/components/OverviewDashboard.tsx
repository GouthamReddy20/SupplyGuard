import { useEffect, useState } from 'react';
import { ApiClientError, type ApiClient } from '../lib/api';
import type { DashboardOverviewDto } from '../types/api';
import { StatusBadge } from './StatusBadge';

export interface OverviewDashboardProps {
  readonly apiClient: ApiClient;
  readonly onNavigate: (path: string) => void;
}

export function OverviewDashboard({ apiClient, onNavigate }: OverviewDashboardProps) {
  const [overview, setOverview] = useState<DashboardOverviewDto | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reloadNonce, setReloadNonce] = useState(0);

  useEffect(() => {
    if (typeof apiClient.getDashboardOverview !== 'function') {
      return;
    }
    const controller = new AbortController();
    void apiClient
      .getDashboardOverview(controller.signal)
      .then((result) => {
        if (!controller.signal.aborted) {
          setOverview(result);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        setError(
          err instanceof ApiClientError ? err.message : 'Unable to load portfolio overview.',
        );
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [apiClient, reloadNonce]);

  if (loading && !overview) {
    return (
      <section
        role="status"
        className="rounded-xl border border-slate-200 bg-white p-8 text-center text-sm text-slate-600 shadow-sm"
      >
        Loading portfolio assurance overview...
      </section>
    );
  }

  if (error) {
    return (
      <section
        role="alert"
        className="rounded-xl border border-rose-200 bg-rose-50 p-6 text-sm text-rose-900 shadow-sm"
      >
        <h2 className="font-semibold">Failed to load portfolio overview</h2>
        <p className="mt-1 text-rose-700">{error}</p>
        <button
          type="button"
          onClick={() => setReloadNonce((n) => n + 1)}
          className="mt-3 rounded-lg bg-rose-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-600"
        >
          Retry
        </button>
      </section>
    );
  }

  if (!overview) {
    return null;
  }

  const { coverage, assuranceBreakdown, vulnerabilitySummary, recentScans } = overview;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-slate-900">Portfolio Assurance Overview</h2>
          <p className="mt-0.5 text-xs text-slate-600">
            Assurance posture across {coverage.evaluatedProjectCount} of{' '}
            {coverage.totalOwnedProjects} owned project
            {coverage.totalOwnedProjects === 1 ? '' : 's'}.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setReloadNonce((n) => n + 1)}
            disabled={loading}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
          >
            {loading ? 'Refreshing...' : 'Refresh'}
          </button>
          <button
            type="button"
            onClick={() => onNavigate('/projects')}
            className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
          >
            Manage Projects
          </button>
        </div>
      </div>

      {coverage.truncated && (
        <div
          role="note"
          className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-xs text-amber-900"
        >
          <strong>Bounded Coverage:</strong> Showing the most recently updated{' '}
          {coverage.evaluatedProjectCount} projects out of {coverage.totalOwnedProjects} total owned
          projects (limit {coverage.maxProjects}). Visit{' '}
          <button
            type="button"
            onClick={() => onNavigate('/projects')}
            className="font-semibold underline hover:text-amber-700"
          >
            Projects
          </button>{' '}
          to inspect all repositories.
        </div>
      )}

      {coverage.totalOwnedProjects === 0 ? (
        <section className="rounded-xl border border-slate-200 bg-white p-8 text-center shadow-sm">
          <h3 className="text-base font-semibold text-slate-900">No projects registered yet</h3>
          <p className="mt-1 text-sm text-slate-600">
            Register a public GitHub repository to run SBOM generation, vulnerability matching, and
            supply-chain assurance evaluation.
          </p>
          <button
            type="button"
            onClick={() => onNavigate('/projects')}
            className="mt-4 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
          >
            Register First Project
          </button>
        </section>
      ) : (
        <>
          <section
            aria-label="Portfolio Assurance Breakdown"
            className="grid gap-3 sm:grid-cols-3 lg:grid-cols-6"
          >
            <MetricCard
              label="Current PASS"
              value={assuranceBreakdown.currentPassCount}
              tone="emerald"
            />
            <MetricCard
              label="Current WARN"
              value={assuranceBreakdown.currentWarnCount}
              tone="amber"
            />
            <MetricCard
              label="Current BLOCK"
              value={assuranceBreakdown.currentBlockCount}
              tone="rose"
            />
            <MetricCard label="Stale" value={assuranceBreakdown.staleCount} tone="orange" />
            <MetricCard
              label="Unevaluated"
              value={assuranceBreakdown.unevaluatedCount}
              tone="slate"
            />
            <MetricCard
              label="Currentness N/A"
              value={assuranceBreakdown.currentnessUnavailableCount}
              tone="sky"
            />
          </section>

          <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-900">
                {vulnerabilitySummary.truncated
                  ? 'Partial Observed Vulnerability Posture (Truncated)'
                  : 'Deduplicated Vulnerability Posture'}
              </h3>
              <span className="text-xs text-slate-500">
                {vulnerabilitySummary.distinctAdvisoryCount} distinct advisories (
                {vulnerabilitySummary.distinctVulnPkgVersionCount} distinct vuln+pkg+version) across{' '}
                {vulnerabilitySummary.affectedComponentRecordCount} component records
              </span>
            </div>
            {vulnerabilitySummary.truncated && (
              <div
                role="note"
                className="mt-2 rounded border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900"
              >
                <strong>Partial Aggregation:</strong> Observed findings exceeded the{' '}
                {vulnerabilitySummary.maxFindingRecords.toLocaleString()}-record query bound. Counts
                below reflect only the first{' '}
                {vulnerabilitySummary.maxFindingRecords.toLocaleString()} deterministically ordered
                records and are not exact portfolio totals.
              </div>
            )}
            <div className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-5">
              <SeverityBox
                label="Critical"
                value={vulnerabilitySummary.bySeverity.CRITICAL}
                tone="rose"
              />
              <SeverityBox
                label="High"
                value={vulnerabilitySummary.bySeverity.HIGH}
                tone="orange"
              />
              <SeverityBox
                label="Medium"
                value={vulnerabilitySummary.bySeverity.MEDIUM}
                tone="amber"
              />
              <SeverityBox label="Low" value={vulnerabilitySummary.bySeverity.LOW} tone="sky" />
              <SeverityBox
                label="Unknown"
                value={vulnerabilitySummary.bySeverity.UNKNOWN}
                tone="slate"
              />
            </div>
            {vulnerabilitySummary.staleOrIncompleteScanCount > 0 && (
              <p className="mt-2 text-[11px] text-amber-700">
                Note: {vulnerabilitySummary.staleOrIncompleteScanCount} evaluated project(s) have
                stale or incomplete Phase 8 vulnerability coverage.
              </p>
            )}
          </section>
        </>
      )}

      <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-900">Recent Scans</h3>
          <span className="text-xs text-slate-500">{recentScans.length} shown</span>
        </div>

        {recentScans.length === 0 ? (
          <p className="mt-3 text-sm text-slate-600">
            No scans have been created yet. Open a project to start your first scan.
          </p>
        ) : (
          <div className="mt-3 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500">
                  <th className="py-2 pr-3 font-medium">Project</th>
                  <th className="py-2 pr-3 font-medium">Commit</th>
                  <th className="py-2 pr-3 font-medium">Lifecycle</th>
                  <th className="py-2 pr-3 font-medium">Latest Assurance</th>
                  <th className="py-2 pr-3 font-medium">Created</th>
                  <th className="py-2 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {recentScans.map((scan) => (
                  <tr key={scan.scanId} className="hover:bg-slate-50">
                    <td className="py-2.5 pr-3">
                      <button
                        type="button"
                        onClick={() => onNavigate(`/projects/${scan.projectId}`)}
                        className="font-semibold text-slate-900 hover:text-emerald-700 hover:underline"
                      >
                        {scan.projectName}
                      </button>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-600">
                      {scan.resolvedCommitSha.slice(0, 7)}
                    </td>
                    <td className="py-2.5 pr-3">
                      <StatusBadge status={scan.lifecycleStatus} />
                    </td>
                    <td className="py-2.5 pr-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {scan.latestDecisionOutcome ? (
                          <StatusBadge status={scan.latestDecisionOutcome} />
                        ) : (
                          <StatusBadge status="UNEVALUATED" label="Not evaluated" />
                        )}
                        <StatusBadge status={scan.currentnessStatus} />
                      </div>
                    </td>
                    <td className="py-2.5 pr-3 text-slate-600">
                      {new Date(scan.scanCreatedAt).toLocaleString()}
                    </td>
                    <td className="py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => onNavigate(`/scans/${scan.scanId}`)}
                        className="rounded border border-slate-300 px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
                      >
                        Open Scan
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

function MetricCard({
  label,
  value,
  tone,
}: {
  readonly label: string;
  readonly value: number;
  readonly tone: 'emerald' | 'amber' | 'rose' | 'orange' | 'slate' | 'sky';
}) {
  const borderClass: Record<typeof tone, string> = {
    emerald: 'border-emerald-200 bg-emerald-50/70 text-emerald-900',
    amber: 'border-amber-200 bg-amber-50/70 text-amber-900',
    rose: 'border-rose-200 bg-rose-50/70 text-rose-900',
    orange: 'border-orange-200 bg-orange-50/70 text-orange-900',
    slate: 'border-slate-200 bg-slate-50 text-slate-900',
    sky: 'border-sky-200 bg-sky-50/70 text-sky-900',
  };

  return (
    <div className={`rounded-xl border p-3.5 shadow-sm ${borderClass[tone]}`}>
      <p className="text-[11px] font-medium uppercase tracking-wide opacity-80">{label}</p>
      <p className="mt-1 text-2xl font-bold">{value}</p>
    </div>
  );
}

function SeverityBox({
  label,
  value,
  tone,
}: {
  readonly label: string;
  readonly value: number;
  readonly tone: 'rose' | 'orange' | 'amber' | 'sky' | 'slate';
}) {
  const toneClass: Record<typeof tone, string> = {
    rose: 'border-rose-200 bg-rose-50 text-rose-900',
    orange: 'border-orange-200 bg-orange-50 text-orange-900',
    amber: 'border-amber-200 bg-amber-50 text-amber-900',
    sky: 'border-sky-200 bg-sky-50 text-sky-900',
    slate: 'border-slate-200 bg-slate-50 text-slate-900',
  };

  return (
    <div className={`rounded-lg border px-3 py-2 ${toneClass[tone]}`}>
      <p className="text-[11px] font-medium opacity-80">{label}</p>
      <p className="mt-0.5 text-lg font-bold">{value}</p>
    </div>
  );
}
