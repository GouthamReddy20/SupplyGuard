import { useRef, useState } from 'react';
import type { ApiClient } from '../lib/api';
import type { QualityFindingDto } from '../types/api';

interface ScanQualityPanelProps {
  readonly scanId: string;
  readonly apiClient: ApiClient;
}

interface ScopeTotals {
  readonly direct: number;
  readonly transitive: number;
  readonly unknown: number;
}

export function ScanQualityPanel({ scanId, apiClient }: ScanQualityPanelProps) {
  const [findings, setFindings] = useState<readonly QualityFindingDto[]>([]);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [scopeTotals, setScopeTotals] = useState<ScopeTotals | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const requestSeqRef = useRef(0);

  async function loadFindings(targetPage = page) {
    if (!apiClient.listScanQualityFindings) return;
    const seq = ++requestSeqRef.current;
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.listScanQualityFindings(scanId, { page: targetPage, limit: 25 });
      if (seq !== requestSeqRef.current) return;
      setFindings(res.findings);
      setPage(res.pagination.page);
      setTotalPages(res.pagination.totalPages);
      setLoaded(true);
    } catch (err) {
      if (seq !== requestSeqRef.current) return;
      setError(err instanceof Error ? err.message : 'Failed to load quality findings.');
    } finally {
      if (seq === requestSeqRef.current) {
        setLoading(false);
      }
    }
  }

  async function handleAnalyze() {
    if (!apiClient.analyzeScanQuality || loading) return;
    setLoading(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiClient.analyzeScanQuality(scanId);
      const okCount = res.results.filter((r) => r.status === 'SUCCEEDED').length;
      const totals = res.results.reduce<ScopeTotals>(
        (acc, r) =>
          r.status === 'SUCCEEDED' && r.summary
            ? {
                direct: acc.direct + r.summary.directCount,
                transitive: acc.transitive + r.summary.transitiveCount,
                unknown: acc.unknown + r.summary.unknownCount,
              }
            : acc,
        { direct: 0, transitive: 0, unknown: 0 },
      );
      setScopeTotals(totals);
      setNotice(`Analyzed ${okCount}/${res.results.length} SBOM(s).`);
      await loadFindings(1);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Quality analysis failed.');
      setLoading(false);
    }
  }

  return (
    <div className="mt-2 border-t border-slate-200 pt-2 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-medium text-slate-700">SBOM Quality (D1–D4)</span>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadFindings(page)}
            className="rounded border border-slate-300 bg-white px-2 py-1 text-slate-700 hover:bg-slate-100 disabled:opacity-50"
          >
            {loaded ? 'Refresh Quality' : 'Load Quality'}
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={() => void handleAnalyze()}
            className="rounded border border-emerald-300 bg-emerald-50 px-2 py-1 text-emerald-700 hover:bg-emerald-100 disabled:opacity-50"
          >
            Analyze Quality
          </button>
        </div>
      </div>

      {scopeTotals && (
        <p className="mt-1 text-slate-600">
          Direct: {scopeTotals.direct} · Transitive: {scopeTotals.transitive} · Unknown:{' '}
          {scopeTotals.unknown}
        </p>
      )}

      {error && (
        <p role="alert" className="mt-1 text-red-700">
          {error}
        </p>
      )}
      {notice && <p className="mt-1 text-emerald-700">{notice}</p>}

      {loaded && findings.length === 0 && (
        <p className="mt-1 text-slate-500">No quality findings recorded.</p>
      )}

      {findings.length > 0 && (
        <>
          <ul className="mt-2 space-y-1">
            {findings.map((f) => (
              <li
                key={f.id}
                className="rounded border border-slate-200 bg-white px-2 py-1 text-slate-700"
              >
                <span className="font-semibold">
                  [{f.severity}] {f.dimension}
                </span>{' '}
                · <span className="font-mono">{f.code}</span>: {f.message}
              </li>
            ))}
          </ul>
          {totalPages > 1 && (
            <div className="mt-2 flex items-center justify-between text-slate-600">
              <span>
                Page {page} of {totalPages}
              </span>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={loading || page <= 1}
                  onClick={() => void loadFindings(page - 1)}
                  className="rounded border border-slate-300 bg-white px-2 py-0.5 disabled:opacity-50"
                >
                  Previous
                </button>
                <button
                  type="button"
                  disabled={loading || page >= totalPages}
                  onClick={() => void loadFindings(page + 1)}
                  className="rounded border border-slate-300 bg-white px-2 py-0.5 disabled:opacity-50"
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
