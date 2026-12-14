import { useEffect, useState } from 'react';
import { ApiClientError, type ApiClient } from '../lib/api';
import {
  buildSafeReportFilename,
  serializeReportCsv,
  serializeReportJson,
  triggerUtf8Download,
} from '../lib/exportUtils';
import type { AssuranceReportDto } from '../types/api';
import { StatusBadge } from './StatusBadge';

export interface AssuranceReportViewProps {
  readonly scanId: string;
  readonly decisionId: string;
  readonly apiClient: ApiClient;
  readonly onNavigate: (path: string) => void;
}

export function AssuranceReportView({
  scanId,
  decisionId,
  apiClient,
  onNavigate,
}: AssuranceReportViewProps) {
  const [report, setReport] = useState<AssuranceReportDto | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  useEffect(() => {
    if (typeof apiClient.getAssuranceReport !== 'function') {
      return;
    }
    const controller = new AbortController();
    void apiClient
      .getAssuranceReport(scanId, decisionId, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) {
          setReport(res);
          setError(null);
        }
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        setError(err instanceof ApiClientError ? err.message : 'Unable to load assurance report.');
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [apiClient, scanId, decisionId]);

  function handleExportJson() {
    if (!report) return;
    setExportError(null);
    try {
      const json = serializeReportJson(report);
      const filename = buildSafeReportFilename(scanId, decisionId, 'json');
      triggerUtf8Download(json, 'application/json;charset=utf-8', filename);
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'Unable to export JSON report.');
    }
  }

  function handleExportCsv() {
    if (!report) return;
    setExportError(null);
    try {
      const csv = serializeReportCsv(report);
      const filename = buildSafeReportFilename(scanId, decisionId, 'csv');
      triggerUtf8Download(csv, 'text/csv;charset=utf-8', filename);
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'Unable to export CSV report.');
    }
  }

  if (loading && !report) {
    return (
      <section
        role="status"
        className="rounded-xl border border-slate-200 bg-white p-8 text-center text-sm text-slate-600"
      >
        Generating assurance report...
      </section>
    );
  }

  if (error) {
    return (
      <section
        role="alert"
        className="rounded-xl border border-rose-200 bg-rose-50 p-6 text-sm text-rose-900"
      >
        <p className="font-semibold">Unable to load assurance report</p>
        <p className="mt-1">{error}</p>
        <button
          type="button"
          onClick={() => onNavigate(`/scans/${scanId}`)}
          className="mt-3 rounded-lg border border-rose-300 bg-white px-3 py-1.5 text-xs font-semibold text-rose-800"
        >
          Back to Scan Workspace
        </button>
      </section>
    );
  }

  if (!report) return null;

  return (
    <div className="space-y-6">
      <div
        data-print-hidden="true"
        className="no-print flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white p-4 shadow-sm"
      >
        <button
          type="button"
          onClick={() => onNavigate(`/scans/${scanId}`)}
          className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
        >
          ← Back to Scan Workspace
        </button>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => window.print()}
            className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
          >
            Print / Save PDF
          </button>
          <button
            type="button"
            onClick={handleExportJson}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50"
          >
            Export JSON
          </button>
          <button
            type="button"
            onClick={handleExportCsv}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50"
          >
            Export CSV
          </button>
        </div>
      </div>

      {exportError && (
        <div
          role="alert"
          className="rounded-lg border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-900"
        >
          {exportError}
        </div>
      )}

      <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-emerald-700">
              SupplyGuard Assurance Report v{report.reportVersion}
            </p>
            <h2 className="mt-1 text-2xl font-bold text-slate-900">{report.project.name}</h2>
            <p className="mt-0.5 font-mono text-xs text-slate-600">
              {report.project.repoOwner}/{report.project.repoName} • Ref {report.scan.requestedRef}{' '}
              @ {report.scan.resolvedCommitSha}
            </p>
          </div>
          <div className="flex flex-col items-end gap-1.5">
            <div className="flex items-center gap-2">
              <StatusBadge status={report.decision.decisionOutcome ?? report.decision.status} />
              {report.decision.reliabilityTier && (
                <StatusBadge status={report.decision.reliabilityTier} />
              )}
            </div>
            <span className="text-xs text-slate-600">
              Known Risk: <strong>{report.decision.knownRiskLevel ?? 'N/A'}</strong> • Effective
              Risk: <strong>{report.decision.effectiveRiskLevel ?? 'N/A'}</strong>
            </span>
          </div>
        </div>

        <dl className="mt-4 grid gap-3 text-xs sm:grid-cols-3">
          <div>
            <dt className="text-slate-500">Decision ID</dt>
            <dd className="font-mono text-slate-900">{report.decision.id}</dd>
          </div>
          <div>
            <dt className="text-slate-500">Evaluation Reference (Historical Snapshot)</dt>
            <dd className="text-slate-900">
              {new Date(report.decision.evaluationReferenceAt).toLocaleString()}
            </dd>
          </div>
          <div>
            <dt className="text-slate-500">Policy Version</dt>
            <dd className="text-slate-900">{report.decision.policyVersion}</dd>
          </div>
        </dl>

        <div
          className={`mt-4 rounded-lg border p-3 text-xs ${
            !report.currentness.isCurrent
              ? 'border-amber-300 bg-amber-50 text-amber-950'
              : 'border-emerald-200 bg-emerald-50 text-emerald-950'
          }`}
        >
          <div className="font-semibold">
            Currentness Check (as of {new Date(report.currentness.checkedAt).toLocaleString()}):{' '}
            {!report.currentness.isCurrent
              ? 'STALE — Scan evidence or policy has changed since this evaluation'
              : 'CURRENT — Matches latest scan evidence and policy'}
          </div>
          {report.currentness.staleReasons.length > 0 && (
            <ul className="mt-1 list-inside list-disc">
              {report.currentness.staleReasons.map((reason) => (
                <li key={reason}>{reason}</li>
              ))}
            </ul>
          )}
        </div>
      </section>

      <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <h3 className="text-base font-semibold text-slate-900">
          Evaluation-Time Evidence & Reliability Dimensions
        </h3>
        <div className="grid gap-3 text-xs sm:grid-cols-3">
          {report.decision.dimensionResults.map((dim) => (
            <div key={dim.dimension} className="rounded-lg border border-slate-200 bg-slate-50 p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-slate-800">{dim.dimension}</span>
                <StatusBadge status={dim.status} />
              </div>
              <p className="mt-1 text-slate-600">{dim.explanation}</p>
            </div>
          ))}
        </div>

        <div className="grid gap-4 text-xs sm:grid-cols-2">
          <div className="rounded-lg border border-slate-200 p-3">
            <h4 className="font-semibold text-slate-900">SBOM & Coverage Snapshot</h4>
            <p className="mt-1 text-slate-700">
              SBOM artifacts in snapshot: <strong>{report.snapshotSummary.sbomCount}</strong> • Vuln
              coverage: {report.snapshotSummary.phase8.vulnerabilityCoverage} • License coverage:{' '}
              {report.snapshotSummary.phase8.licenseCoverage}
            </p>
          </div>
          <div className="rounded-lg border border-slate-200 p-3">
            <h4 className="font-semibold text-slate-900">Snapshot Findings Summary</h4>
            <p className="mt-1 text-slate-700">
              Vulnerabilities — Critical: {report.snapshotSummary.vulnBySeverity.CRITICAL}, High:{' '}
              {report.snapshotSummary.vulnBySeverity.HIGH}, Medium:{' '}
              {report.snapshotSummary.vulnBySeverity.MEDIUM} • Licenses Restricted:{' '}
              {report.snapshotSummary.licenseByStatus.RESTRICTED} • Metadata Warnings:{' '}
              {report.snapshotSummary.metadataWarnCount}
            </p>
          </div>
        </div>
      </section>

      <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <h3 className="text-base font-semibold text-slate-900">
          Remediation Recommendations ({report.recommendations.length})
        </h3>
        {report.recommendations.length === 0 ? (
          <p className="mt-2 text-xs text-slate-600">No remediation actions triggered.</p>
        ) : (
          <ul className="mt-3 space-y-2.5 text-xs">
            {report.recommendations.map((rec) => (
              <li key={rec.code} className="rounded-lg border border-slate-200 p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-900">{rec.title}</span>
                  <StatusBadge status={rec.severity} />
                </div>
                <p className="mt-1 text-slate-700">{rec.guidance}</p>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
