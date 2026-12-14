import { useState, type ChangeEvent } from 'react';
import type { ApiClient } from '../lib/api';
import { computeScanWorkflowEligibility } from '../lib/scanEligibility';
import type { SbomArtifactDto, Scan, ScanEligibilityDto } from '../types/api';
import { ScanQualityPanel } from './ScanQualityPanel';
import { ScanFindingsPanel } from './ScanFindingsPanel';
import { ScanAssurancePanel } from './ScanAssurancePanel';

const MAX_SBOM_BYTES = 10 * 1024 * 1024;

interface ScanSbomPanelProps {
  readonly scanId: string;
  readonly apiClient: ApiClient;
  readonly scan?: Scan;
}

export function ScanSbomPanel({ scanId, apiClient, scan }: ScanSbomPanelProps) {
  const [sboms, setSboms] = useState<readonly SbomArtifactDto[]>([]);
  const [eligibility, setEligibility] = useState<ScanEligibilityDto | undefined>(undefined);
  const [loaded, setLoaded] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  async function loadSboms() {
    setLoading(true);
    setError(null);
    try {
      if (!apiClient.listScanSboms) return;
      const [sbomsRes, scanRes] = await Promise.all([
        apiClient.listScanSboms(scanId),
        scan && typeof apiClient.getScan === 'function'
          ? apiClient.getScan(scanId).catch(() => null)
          : Promise.resolve(null),
      ]);
      setSboms(sbomsRes.sboms);
      if (scanRes?.eligibility) {
        setEligibility(scanRes.eligibility);
      }
      setLoaded(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load SBOMs.');
    } finally {
      setLoading(false);
    }
  }

  async function handleIngestGenerated() {
    setLoading(true);
    setError(null);
    setNotice(null);
    try {
      if (!apiClient.ingestGeneratedSboms) return;
      const res = await apiClient.ingestGeneratedSboms(scanId);
      setSboms((prev) => {
        const byId = new Map(prev.map((s) => [s.id, s]));
        for (const s of res.sboms) byId.set(s.id, s);
        return Array.from(byId.values());
      });
      setLoaded(true);
      setNotice(`Ingested ${res.sboms.length} generated SBOM(s).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to ingest generated SBOMs.');
    } finally {
      setLoading(false);
    }
  }

  async function handleFileUpload(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;

    if (file.size > MAX_SBOM_BYTES) {
      setError('SBOM file exceeds the 10 MB maximum size limit.');
      return;
    }

    setLoading(true);
    setError(null);
    setNotice(null);
    try {
      if (!apiClient.importSbom) return;
      const res = await apiClient.importSbom(scanId, file);
      setSboms((prev) => [res.sbom, ...prev.filter((s) => s.id !== res.sbom.id)]);
      setLoaded(true);
      setNotice(`Imported ${res.sbom.format} ${res.sbom.specVersion} SBOM.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to import SBOM.');
    } finally {
      setLoading(false);
    }
  }

  const workflow = scan ? computeScanWorkflowEligibility(scan, sboms, eligibility) : null;

  return (
    <div className="mt-2 rounded border border-slate-200 bg-slate-50 p-2 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-medium text-slate-700">SBOMs</span>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={loading}
            onClick={() => void loadSboms()}
            className="rounded border border-slate-300 bg-white px-2 py-1 text-slate-700 hover:bg-slate-100 disabled:opacity-50"
          >
            {loaded ? 'Refresh SBOMs' : 'Load SBOMs'}
          </button>
          <button
            type="button"
            disabled={loading || (workflow !== null && !workflow.ingestGenerated.enabled)}
            title={workflow?.ingestGenerated.reason}
            onClick={() => void handleIngestGenerated()}
            className="rounded border border-slate-300 bg-white px-2 py-1 text-slate-700 hover:bg-slate-100 disabled:opacity-50"
          >
            Ingest Runner SBOMs
          </button>
          <label className="cursor-pointer rounded border border-indigo-300 bg-indigo-50 px-2 py-1 text-indigo-700 hover:bg-indigo-100">
            Import JSON SBOM
            <input
              type="file"
              accept=".json,application/json"
              disabled={loading}
              onChange={(e) => void handleFileUpload(e)}
              className="sr-only"
            />
          </label>
        </div>
      </div>

      {error && (
        <p role="alert" className="mt-1 text-red-700">
          {error}
        </p>
      )}
      {notice && <p className="mt-1 text-emerald-700">{notice}</p>}

      {loaded && sboms.length === 0 && (
        <p className="mt-1 text-slate-500">No SBOMs recorded for this scan yet.</p>
      )}

      {sboms.length > 0 && (
        <ul className="mt-2 space-y-1">
          {sboms.map((sbom) => (
            <li
              key={sbom.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded bg-white px-2 py-1 border border-slate-200"
            >
              <span>
                <span className="font-semibold">{sbom.origin}</span> · {sbom.format}{' '}
                {sbom.specVersion}
                {sbom.importedProvenanceStatus ? ` · ${sbom.importedProvenanceStatus}` : ''}
              </span>
              <span className="text-slate-500">
                {sbom.componentCount} components · {sbom.edgeCount} edges
              </span>
            </li>
          ))}
        </ul>
      )}

      <ScanQualityPanel scanId={scanId} apiClient={apiClient} />
      <ScanFindingsPanel
        scanId={scanId}
        apiClient={apiClient}
        vulnDisabled={workflow !== null && !workflow.analyzeVulnerabilities.enabled}
        vulnDisabledReason={workflow?.analyzeVulnerabilities.reason}
      />
      <ScanAssurancePanel scanId={scanId} apiClient={apiClient} />
    </div>
  );
}
