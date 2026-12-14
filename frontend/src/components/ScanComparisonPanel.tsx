import { useState } from 'react';
import { ApiClientError, type ApiClient } from '../lib/api';
import type { AssuranceComparisonDto, Scan } from '../types/api';
import { StatusBadge } from './StatusBadge';

export interface ScanComparisonPanelProps {
  readonly scans: readonly Scan[];
  readonly apiClient: ApiClient;
}

export function ScanComparisonPanel({ scans, apiClient }: ScanComparisonPanelProps) {
  const [leftScanId, setLeftScanId] = useState(scans[1]?.id ?? '');
  const [rightScanId, setRightScanId] = useState(scans[0]?.id ?? '');
  const [comparison, setComparison] = useState<AssuranceComparisonDto | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const effectiveLeftScanId = leftScanId || scans[1]?.id || '';
  const effectiveRightScanId = rightScanId || scans[0]?.id || '';

  if (
    scans.length < 2 ||
    typeof apiClient.listAssuranceHistory !== 'function' ||
    typeof apiClient.compareAssuranceDecisions !== 'function'
  ) {
    return null;
  }

  async function handleCompare() {
    if (
      !effectiveLeftScanId ||
      !effectiveRightScanId ||
      effectiveLeftScanId === effectiveRightScanId
    ) {
      setError('Select two different scans to compare.');
      return;
    }
    setLoading(true);
    setError(null);
    setComparison(null);

    try {
      const [leftHist, rightHist] = await Promise.all([
        apiClient.listAssuranceHistory!(effectiveLeftScanId, { page: 1, limit: 1 }),
        apiClient.listAssuranceHistory!(effectiveRightScanId, { page: 1, limit: 1 }),
      ]);
      const leftDecision = leftHist.decisions[0];
      const rightDecision = rightHist.decisions[0];
      if (!leftDecision || !rightDecision) {
        setError('Both selected scans must have an assurance decision to compare.');
        return;
      }
      const result = await apiClient.compareAssuranceDecisions!(leftDecision.id, rightDecision.id);
      setComparison(result);
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : 'Unable to compare assurance decisions.',
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
      <div>
        <h3 className="text-sm font-semibold text-white">Compare Scans (Assurance Delta)</h3>
        <p className="mt-0.5 text-xs text-slate-400">
          Compare the latest assurance decisions between two scans in this project.
        </p>
      </div>

      <div className="mt-3 flex flex-wrap items-end gap-3">
        <div className="min-w-[180px] flex-1">
          <label htmlFor="compare-left-scan" className="block text-xs font-medium text-slate-300">
            Baseline Scan
          </label>
          <select
            id="compare-left-scan"
            value={leftScanId}
            onChange={(e) => setLeftScanId(e.target.value)}
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100"
          >
            <option value="">Select baseline scan</option>
            {scans.map((scan) => (
              <option key={scan.id} value={scan.id}>
                {scan.requestedRef} ({scan.resolvedCommitSha.slice(0, 7)}) — {scan.lifecycleStatus}
              </option>
            ))}
          </select>
        </div>

        <div className="min-w-[180px] flex-1">
          <label htmlFor="compare-right-scan" className="block text-xs font-medium text-slate-300">
            Target Scan
          </label>
          <select
            id="compare-right-scan"
            value={rightScanId}
            onChange={(e) => setRightScanId(e.target.value)}
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100"
          >
            <option value="">Select target scan</option>
            {scans.map((scan) => (
              <option key={scan.id} value={scan.id}>
                {scan.requestedRef} ({scan.resolvedCommitSha.slice(0, 7)}) — {scan.lifecycleStatus}
              </option>
            ))}
          </select>
        </div>

        <button
          type="button"
          onClick={() => void handleCompare()}
          disabled={loading}
          className="rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
        >
          {loading ? 'Comparing...' : 'Compare'}
        </button>
      </div>

      {error && (
        <div
          role="alert"
          className="mt-3 rounded border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-xs text-rose-200"
        >
          {error}
        </div>
      )}

      {comparison && (
        <div className="mt-4 space-y-3 rounded-lg border border-slate-800 bg-slate-900/70 p-3 text-xs text-slate-200">
          <div className="flex flex-wrap items-center gap-3">
            <span>
              Decision: <StatusBadge status={comparison.left.decisionOutcome ?? 'UNKNOWN'} /> →{' '}
              <StatusBadge status={comparison.right.decisionOutcome ?? 'UNKNOWN'} />
            </span>
            <span>
              Reliability Tier:{' '}
              <StatusBadge status={comparison.left.reliabilityTier ?? 'UNKNOWN'} /> →{' '}
              <StatusBadge status={comparison.right.reliabilityTier ?? 'UNKNOWN'} />
            </span>
          </div>

          {comparison.comparabilityNotes.length > 0 && (
            <ul className="list-inside list-disc text-[11px] text-amber-300">
              {comparison.comparabilityNotes.map((note) => (
                <li key={note}>{note}</li>
              ))}
            </ul>
          )}

          <div className="grid gap-2 sm:grid-cols-3">
            {comparison.dimensionDeltas.map((d) => (
              <div
                key={d.dimension}
                className="rounded border border-slate-800 bg-slate-950/50 p-2"
              >
                <div className="text-[11px] text-slate-400">{d.dimension}</div>
                <div className="mt-0.5 font-mono text-xs">
                  {d.leftStatus ?? '—'} → {d.rightStatus ?? '—'}
                  {d.changed ? ' *' : ''}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
