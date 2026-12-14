import { useEffect, useRef, useState } from 'react';
import type { ApiClient } from '../lib/api';
import type { AssuranceDecisionDto } from '../types/api';

interface ScanAssurancePanelProps {
  readonly scanId: string;
  readonly apiClient: ApiClient;
}

export function ScanAssurancePanel({ scanId, apiClient }: ScanAssurancePanelProps) {
  const [prevScanId, setPrevScanId] = useState(scanId);
  const [decision, setDecision] = useState<AssuranceDecisionDto | null>(null);
  const [isCurrent, setIsCurrent] = useState(true);
  const [staleReasons, setStaleReasons] = useState<readonly string[]>([]);
  const [history, setHistory] = useState<readonly AssuranceDecisionDto[]>([]);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const seqRef = useRef(0);

  if (prevScanId !== scanId) {
    setPrevScanId(scanId);
    setDecision(null);
    setIsCurrent(true);
    setStaleReasons([]);
    setHistory([]);
    setPage(1);
    setTotalPages(1);
    setLoading(false);
    setError(null);
  }

  useEffect(() => {
    seqRef.current += 1;
  }, [scanId]);

  async function loadLatestAndHistory(nextPage = 1) {
    const seq = ++seqRef.current;
    setLoading(true);
    setError(null);
    try {
      if (apiClient.getLatestAssurance) {
        const latest = await apiClient.getLatestAssurance(scanId);
        if (seq !== seqRef.current) return;
        setDecision(latest.decision);
        setIsCurrent(latest.isCurrent);
        setStaleReasons(latest.staleReasons);
      }
      if (apiClient.listAssuranceHistory) {
        const hist = await apiClient.listAssuranceHistory(scanId, { page: nextPage, limit: 10 });
        if (seq !== seqRef.current) return;
        setHistory(hist.decisions);
        setPage(hist.pagination.page);
        setTotalPages(hist.pagination.totalPages);
      }
    } catch (err) {
      if (seq !== seqRef.current) return;
      setError(err instanceof Error ? err.message : 'Failed to load assurance evaluation.');
    } finally {
      if (seq === seqRef.current) setLoading(false);
    }
  }

  async function runEvaluation(forceReevaluate: boolean) {
    if (loading) return;
    const seq = ++seqRef.current;
    setLoading(true);
    setError(null);
    try {
      if (apiClient.evaluateAssurance) {
        const res = await apiClient.evaluateAssurance(scanId, { forceReevaluate });
        if (seq !== seqRef.current) return;
        setDecision(res.decision);
        setIsCurrent(true);
        setStaleReasons([]);
      }
      if (apiClient.listAssuranceHistory) {
        const hist = await apiClient.listAssuranceHistory(scanId, { page: 1, limit: 10 });
        if (seq !== seqRef.current) return;
        setHistory(hist.decisions);
        setPage(hist.pagination.page);
        setTotalPages(hist.pagination.totalPages);
      }
    } catch (err) {
      if (seq !== seqRef.current) return;
      setError(err instanceof Error ? err.message : 'Assurance evaluation failed.');
    } finally {
      if (seq === seqRef.current) setLoading(false);
    }
  }

  return (
    <div className="mt-2 border-t border-slate-200 pt-2 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-semibold text-slate-700">Assurance Engine</span>
        <div className="flex flex-wrap gap-1">
          <button
            type="button"
            disabled={loading}
            onClick={() => void runEvaluation(false)}
            className="rounded border border-emerald-300 bg-emerald-50 px-2 py-0.5 text-emerald-800 disabled:opacity-50"
          >
            Evaluate Assurance
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={() => void runEvaluation(true)}
            className="rounded border border-slate-300 bg-white px-2 py-0.5 text-slate-700 disabled:opacity-50"
          >
            Force Reevaluate
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadLatestAndHistory(1)}
            className="rounded border border-slate-300 bg-white px-2 py-0.5 text-slate-700 disabled:opacity-50"
          >
            Refresh Assurance
          </button>
        </div>
      </div>

      {error && (
        <p role="alert" className="mt-1 text-red-700">
          {error}
        </p>
      )}

      {!decision && !loading && !error && (
        <p className="mt-1 text-slate-500">No assurance decision recorded yet.</p>
      )}

      {decision && (
        <div className="mt-2 space-y-2 rounded border border-slate-200 bg-white p-2">
          {!isCurrent && (
            <p
              role="status"
              className="rounded border border-amber-300 bg-amber-50 px-2 py-1 text-amber-900"
            >
              Historical decision is stale ({staleReasons.join(', ') || 'EVIDENCE_CHANGED'}) — not
              current assurance.
            </p>
          )}

          <div className="flex flex-wrap items-center gap-2">
            <span className="font-bold">
              Outcome: {decision.decisionOutcome ?? decision.status}
            </span>
            <span>
              Reliability: {decision.reliabilityTier ?? 'N/A'}
              {decision.hasMinorOptionalMetadataGaps ? ' (minor optional gaps)' : ''}
            </span>
            <span>Known Risk: {decision.knownRiskLevel ?? 'N/A'}</span>
            <span>Effective Risk: {decision.effectiveRiskLevel ?? 'N/A'}</span>
            <span>Coverage: {decision.coverageStatus ?? 'N/A'}</span>
          </div>

          <div className="text-slate-600">
            Policy: {decision.policyVersion}
            {decision.adapterVersion ? ` (${decision.adapterVersion})` : ''} · Evaluated:{' '}
            {decision.evaluationReferenceAt}
          </div>

          {decision.rationale?.summary && (
            <p className="text-slate-800">{decision.rationale.summary}</p>
          )}

          {decision.triggeredInvariants.length > 0 && (
            <div>
              <p className="font-semibold text-slate-700">Triggered Invariants</p>
              <ul className="mt-1 space-y-0.5">
                {decision.triggeredInvariants.map((inv) => (
                  <li key={inv.name} className="text-slate-700">
                    [{inv.outcome}] {inv.name}: {inv.message}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {decision.dimensionResults.length > 0 && (
            <div>
              <p className="font-semibold text-slate-700">Reliability Dimensions (D1–D7)</p>
              <ul className="mt-1 space-y-0.5">
                {decision.dimensionResults.map((d) => (
                  <li key={d.dimension} className="text-slate-700">
                    <span className="font-semibold">{d.dimension}</span> [{d.applicability} /{' '}
                    {d.status}]: {d.explanation}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {history.length > 0 && (
        <div className="mt-2">
          <p className="font-semibold text-slate-700">Assurance History</p>
          <ul className="mt-1 space-y-0.5">
            {history.map((h) => (
              <li key={h.id} className="rounded border border-slate-200 bg-white px-2 py-0.5">
                {h.decisionOutcome ?? h.status} · {h.policyVersion} · {h.startedAt}
              </li>
            ))}
          </ul>
          {totalPages > 1 && (
            <div className="mt-1 flex items-center justify-between text-slate-600">
              <span>
                Page {page} of {totalPages}
              </span>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={loading || page <= 1}
                  onClick={() => void loadLatestAndHistory(page - 1)}
                  className="rounded border border-slate-300 bg-white px-2 py-0.5 disabled:opacity-50"
                >
                  Previous
                </button>
                <button
                  type="button"
                  disabled={loading || page >= totalPages}
                  onClick={() => void loadLatestAndHistory(page + 1)}
                  className="rounded border border-slate-300 bg-white px-2 py-0.5 disabled:opacity-50"
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
