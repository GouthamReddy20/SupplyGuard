import { useRef, useState } from 'react';
import type { ApiClient } from '../lib/api';
import type { LicenseFindingDto, MetadataFindingDto, VulnerabilityFindingDto } from '../types/api';

interface ScanFindingsPanelProps {
  readonly scanId: string;
  readonly apiClient: ApiClient;
  readonly vulnDisabled?: boolean;
  readonly vulnDisabledReason?: string;
}

type ActiveTab = 'VULN' | 'LICENSE' | 'METADATA';

export function ScanFindingsPanel({
  scanId,
  apiClient,
  vulnDisabled = false,
  vulnDisabledReason,
}: ScanFindingsPanelProps) {
  const [tab, setTab] = useState<ActiveTab>('VULN');
  const [vulns, setVulns] = useState<readonly VulnerabilityFindingDto[]>([]);
  const [licenses, setLicenses] = useState<readonly LicenseFindingDto[]>([]);
  const [metadata, setMetadata] = useState<readonly MetadataFindingDto[]>([]);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const seqRef = useRef(0);

  async function loadTab(nextTab: ActiveTab, nextPage = 1) {
    const seq = ++seqRef.current;
    setTab(nextTab);
    setLoading(true);
    setError(null);
    try {
      if (nextTab === 'VULN' && apiClient.listVulnerabilities) {
        const res = await apiClient.listVulnerabilities(scanId, { page: nextPage, limit: 25 });
        if (seq !== seqRef.current) return;
        setVulns(res.findings);
        setPage(res.pagination.page);
        setTotalPages(res.pagination.totalPages);
      } else if (nextTab === 'LICENSE' && apiClient.listLicenses) {
        const res = await apiClient.listLicenses(scanId, { page: nextPage, limit: 25 });
        if (seq !== seqRef.current) return;
        setLicenses(res.findings);
        setPage(res.pagination.page);
        setTotalPages(res.pagination.totalPages);
      } else if (nextTab === 'METADATA' && apiClient.listMetadata) {
        const res = await apiClient.listMetadata(scanId, { page: nextPage, limit: 25 });
        if (seq !== seqRef.current) return;
        setMetadata(res.findings);
        setPage(res.pagination.page);
        setTotalPages(res.pagination.totalPages);
      }
    } catch (err) {
      if (seq !== seqRef.current) return;
      setError(err instanceof Error ? err.message : 'Failed to load findings.');
    } finally {
      if (seq === seqRef.current) setLoading(false);
    }
  }

  async function runAnalyzer(target: ActiveTab) {
    if (loading) return;
    setLoading(true);
    setError(null);
    setNotice(null);
    try {
      if (target === 'VULN' && apiClient.analyzeVulnerabilities) {
        const res = await apiClient.analyzeVulnerabilities(scanId);
        setNotice(`Vulnerability analysis: ${res.status}`);
      } else if (target === 'LICENSE' && apiClient.analyzeLicenses) {
        const res = await apiClient.analyzeLicenses(scanId);
        setNotice(`License analysis: ${res.status}`);
      } else if (target === 'METADATA' && apiClient.analyzeMetadata) {
        const res = await apiClient.analyzeMetadata(scanId);
        setNotice(`Metadata analysis: ${res.status}`);
      }
      await loadTab(target, 1);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Analyzer execution failed.');
      setLoading(false);
    }
  }

  return (
    <div className="mt-2 border-t border-slate-200 pt-2 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex gap-1">
          {(['VULN', 'LICENSE', 'METADATA'] as const).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => void loadTab(t, 1)}
              className={`rounded border px-2 py-0.5 ${
                tab === t
                  ? 'border-slate-700 bg-slate-700 text-white'
                  : 'border-slate-300 bg-white text-slate-700'
              }`}
            >
              {t === 'VULN' ? 'Vulnerabilities' : t === 'LICENSE' ? 'Licenses' : 'Metadata'}
            </button>
          ))}
        </div>
        <button
          type="button"
          disabled={loading || (tab === 'VULN' && vulnDisabled)}
          title={tab === 'VULN' && vulnDisabled ? vulnDisabledReason : undefined}
          onClick={() => void runAnalyzer(tab)}
          className="rounded border border-indigo-300 bg-indigo-50 px-2 py-0.5 text-indigo-700 disabled:opacity-50"
        >
          Run {tab === 'VULN' ? 'Vuln' : tab === 'LICENSE' ? 'License' : 'Metadata'} Analysis
        </button>
      </div>

      {error && (
        <p role="alert" className="mt-1 text-red-700">
          {error}
        </p>
      )}
      {notice && <p className="mt-1 text-emerald-700">{notice}</p>}

      {tab === 'VULN' && (
        <ul className="mt-2 space-y-1">
          {vulns.length === 0 ? (
            <li className="text-slate-500">No vulnerability findings loaded.</li>
          ) : (
            vulns.map((v) => (
              <li key={v.id} className="rounded border border-slate-200 bg-white px-2 py-1">
                <span className="font-semibold">[{v.severity}]</span> {v.primaryVulnId} ·{' '}
                {v.packageName}
                {v.installedVersion ? `@${v.installedVersion}` : ''} · {v.dependencyContext}
                {v.fixedVersions.length > 0 ? ` · Fix: ${v.fixedVersions.join(', ')}` : ''}
              </li>
            ))
          )}
        </ul>
      )}

      {tab === 'LICENSE' && (
        <ul className="mt-2 space-y-1">
          {licenses.length === 0 ? (
            <li className="text-slate-500">No license findings loaded.</li>
          ) : (
            licenses.map((l) => (
              <li key={l.id} className="rounded border border-slate-200 bg-white px-2 py-1">
                <span className="font-semibold">[{l.evaluationStatus}]</span>{' '}
                {l.licenseExpression ?? 'MISSING'} · {l.reason}
              </li>
            ))
          )}
        </ul>
      )}

      {tab === 'METADATA' && (
        <ul className="mt-2 space-y-1">
          {metadata.length === 0 ? (
            <li className="text-slate-500">No metadata findings loaded.</li>
          ) : (
            metadata.map((m) => (
              <li key={m.id} className="rounded border border-slate-200 bg-white px-2 py-1">
                <span className="font-semibold">[{m.severity}]</span> {m.code}: {m.message}
              </li>
            ))
          )}
        </ul>
      )}

      {totalPages > 1 && (
        <div className="mt-2 flex items-center justify-between text-slate-600">
          <span>
            Page {page} of {totalPages}
          </span>
          <div className="flex gap-2">
            <button
              type="button"
              disabled={loading || page <= 1}
              onClick={() => void loadTab(tab, page - 1)}
              className="rounded border border-slate-300 bg-white px-2 py-0.5 disabled:opacity-50"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={loading || page >= totalPages}
              onClick={() => void loadTab(tab, page + 1)}
              className="rounded border border-slate-300 bg-white px-2 py-0.5 disabled:opacity-50"
            >
              Next
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
