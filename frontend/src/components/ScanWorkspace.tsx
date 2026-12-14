import { useCallback, useEffect, useRef, useState, type ChangeEvent } from 'react';
import { ApiClientError, type ApiClient } from '../lib/api';
import { computeScanWorkflowEligibility } from '../lib/scanEligibility';
import type {
  AssuranceDecisionDto,
  AssuranceReportDto,
  LatestAssuranceResponse,
  LicenseFindingDto,
  MetadataFindingDto,
  QualityFindingDto,
  SbomArtifactDto,
  ScanResponse,
  VulnerabilityFindingDto,
  VulnerabilityListResponse,
} from '../types/api';
import { SbomExplorer } from './SbomExplorer';
import { StatusBadge } from './StatusBadge';

export const SCAN_POLL_INTERVAL_MS = 5000;
export const SCAN_MAX_POLL_CYCLES = 24;
export const SCAN_MAX_POLL_ELAPSED_MS = 120_000;
const MAX_SBOM_BYTES = 10 * 1024 * 1024;

type WorkspaceTab =
  | 'assurance'
  | 'sboms'
  | 'quality'
  | 'vulnerabilities'
  | 'licenses'
  | 'recommendations'
  | 'history';

export interface ScanWorkspaceProps {
  readonly scanId: string;
  readonly apiClient: ApiClient;
  readonly onNavigate: (path: string) => void;
}

const RUNNER_STEPS = [
  { key: 'QUEUED', label: '1. Queued' },
  { key: 'DISPATCHED', label: '2. Dispatched' },
  { key: 'RUNNING', label: '3. Runner Executing' },
  { key: 'COLLECTING_RESULTS', label: '4. Artifacts Collected' },
] as const;

export function ScanWorkspace({ scanId, apiClient, onNavigate }: ScanWorkspaceProps) {
  const [scanDetail, setScanDetail] = useState<ScanResponse | null>(null);
  const [sboms, setSboms] = useState<readonly SbomArtifactDto[]>([]);
  const [latestDecision, setLatestDecision] = useState<AssuranceDecisionDto | null>(null);
  const [latestIsCurrent, setLatestIsCurrent] = useState<boolean>(true);
  const [staleReasons, setStaleReasons] = useState<readonly string[]>([]);
  const [latestAttempt, setLatestAttempt] =
    useState<LatestAssuranceResponse['latestAttempt']>(null);
  const [history, setHistory] = useState<readonly AssuranceDecisionDto[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [pollError, setPollError] = useState<string | null>(null);
  const [pollStoppedReason, setPollStoppedReason] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [actionBusy, setActionBusy] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('assurance');
  const [refreshTick, setRefreshTick] = useState(0);

  const [pollCount, setPollCount] = useState(0);
  const activeScanIdRef = useRef(scanId);
  useEffect(() => {
    activeScanIdRef.current = scanId;
  }, [scanId]);

  const [qualityFindings, setQualityFindings] = useState<readonly QualityFindingDto[]>([]);
  const [qualityDimension, setQualityDimension] = useState('');
  const [qualitySeverity, setQualitySeverity] = useState('');
  const [qualityPage, setQualityPage] = useState(1);
  const [qualityTotal, setQualityTotal] = useState(0);
  const [qualityTotalPages, setQualityTotalPages] = useState(1);

  const [vulns, setVulns] = useState<readonly VulnerabilityFindingDto[]>([]);
  const [vulnSummary, setVulnSummary] = useState<VulnerabilityListResponse['summary']>(null);
  const [vulnSearch, setVulnSearch] = useState('');
  const [vulnMatchedOnly, setVulnMatchedOnly] = useState(false);
  const [vulnSeverity, setVulnSeverity] = useState('');
  const [vulnSbomId, setVulnSbomId] = useState('');
  const [vulnPage, setVulnPage] = useState(1);
  const [vulnTotal, setVulnTotal] = useState(0);
  const [vulnTotalPages, setVulnTotalPages] = useState(1);

  const [licenses, setLicenses] = useState<readonly LicenseFindingDto[]>([]);
  const [licenseStatus, setLicenseStatus] = useState('');
  const [licensePage, setLicensePage] = useState(1);
  const [licenseTotal, setLicenseTotal] = useState(0);
  const [licenseTotalPages, setLicenseTotalPages] = useState(1);

  const [metadata, setMetadata] = useState<readonly MetadataFindingDto[]>([]);
  const [metaSeverity, setMetaSeverity] = useState('');
  const [metaCode, setMetaCode] = useState('');
  const [metaPage, setMetaPage] = useState(1);
  const [metaTotal, setMetaTotal] = useState(0);
  const [metaTotalPages, setMetaTotalPages] = useState(1);

  const [reportPreview, setReportPreview] = useState<AssuranceReportDto | null>(null);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportError, setReportError] = useState<string | null>(null);

  const loadWorkspaceCore = useCallback(
    async (signal?: AbortSignal) => {
      const targetScanId = scanId;
      try {
        const [detailRes, sbomsRes, assuranceRes, latestRes] = await Promise.all([
          apiClient.getScan(targetScanId, signal),
          typeof apiClient.listScanSboms === 'function'
            ? apiClient.listScanSboms(targetScanId, signal)
            : Promise.resolve({ sboms: [] }),
          typeof apiClient.listAssuranceHistory === 'function'
            ? apiClient.listAssuranceHistory(targetScanId, { page: 1, limit: 20 }, signal)
            : Promise.resolve({
                decisions: [],
                pagination: { page: 1, limit: 20, total: 0, totalPages: 0 },
              }),
          typeof apiClient.getLatestAssurance === 'function'
            ? apiClient.getLatestAssurance(targetScanId, signal)
            : Promise.resolve(null),
        ]);

        if (signal?.aborted || activeScanIdRef.current !== targetScanId) return;
        setScanDetail(detailRes);
        setSboms(sbomsRes.sboms);
        setHistory(assuranceRes.decisions);
        if (latestRes) {
          setLatestDecision(latestRes.decision);
          setLatestIsCurrent(latestRes.isCurrent);
          setStaleReasons(latestRes.staleReasons);
          setLatestAttempt(latestRes.latestAttempt);
        } else {
          const fallbackSucceeded =
            assuranceRes.decisions.find((d) => d.status === 'SUCCEEDED') ??
            assuranceRes.decisions[0] ??
            null;
          setLatestDecision(fallbackSucceeded);
          setLatestIsCurrent(true);
          setStaleReasons([]);
          setLatestAttempt(null);
        }
        setError(null);
      } catch (err) {
        if (signal?.aborted || activeScanIdRef.current !== targetScanId) return;
        setError(err instanceof ApiClientError ? err.message : 'Unable to load scan workspace.');
      } finally {
        if (!signal?.aborted && activeScanIdRef.current === targetScanId) {
          setLoading(false);
        }
      }
    },
    [apiClient, scanId],
  );

  useEffect(() => {
    const controller = new AbortController();
    void Promise.resolve().then(() => {
      if (controller.signal.aborted) return;
      setPollCount(0);
      setPollError(null);
      setPollStoppedReason(null);
      setLoading(true);
      return loadWorkspaceCore(controller.signal);
    });
    return () => controller.abort();
  }, [loadWorkspaceCore]);

  const lifecycle = scanDetail?.scan.lifecycleStatus;
  const shouldPoll =
    (lifecycle === 'DISPATCHED' || lifecycle === 'RUNNING') && pollStoppedReason === null;

  // Bounded single-in-flight polling (5s interval, max 24 attempts, max 2m elapsed)
  useEffect(() => {
    if (!shouldPoll) return;

    const targetScanId = scanId;
    const startedAt = Date.now();
    let attempts = 0;
    let disposed = false;
    let nextTimer: ReturnType<typeof setTimeout> | undefined;
    let activeController: AbortController | undefined;

    const deadlineTimer = setTimeout(() => {
      disposed = true;
      activeController?.abort();
      if (nextTimer !== undefined) clearTimeout(nextTimer);
      if (activeScanIdRef.current === targetScanId) {
        setPollStoppedReason(
          'Auto-refresh stopped after 2-minute polling window — click Refresh to continue.',
        );
      }
    }, SCAN_MAX_POLL_ELAPSED_MS);

    const scheduleNext = () => {
      if (disposed) return;
      if (attempts >= SCAN_MAX_POLL_CYCLES) {
        setPollStoppedReason('Auto-refresh paused after 24 checks — click Refresh to continue.');
        return;
      }
      if (Date.now() - startedAt >= SCAN_MAX_POLL_ELAPSED_MS) {
        setPollStoppedReason(
          'Auto-refresh stopped after 2-minute polling window — click Refresh to continue.',
        );
        return;
      }

      nextTimer = setTimeout(() => {
        if (disposed) return;
        if (typeof document !== 'undefined' && document.visibilityState === 'hidden') {
          scheduleNext();
          return;
        }
        attempts += 1;
        setPollCount(attempts);
        activeController = new AbortController();
        const ctrl = activeController;

        void apiClient
          .getScan(targetScanId, ctrl.signal)
          .then((res) => {
            if (disposed || ctrl.signal.aborted || activeScanIdRef.current !== targetScanId) {
              return;
            }
            setScanDetail(res);
            setPollError(null);
            if (
              res.scan.lifecycleStatus !== 'DISPATCHED' &&
              res.scan.lifecycleStatus !== 'RUNNING'
            ) {
              disposed = true;
              void loadWorkspaceCore();
            }
          })
          .catch((err: unknown) => {
            if (disposed || ctrl.signal.aborted || activeScanIdRef.current !== targetScanId) {
              return;
            }
            if (err instanceof ApiClientError && err.status === 401) {
              disposed = true;
              setPollError('Session expired or unauthorized. Please sign in again.');
              setPollStoppedReason('Polling stopped due to authentication failure.');
              return;
            }
            setPollError(
              err instanceof ApiClientError ? err.message : 'Status check failed; retrying...',
            );
          })
          .finally(() => {
            if (!disposed && activeScanIdRef.current === targetScanId) {
              scheduleNext();
            }
          });
      }, SCAN_POLL_INTERVAL_MS);
    };

    scheduleNext();

    return () => {
      disposed = true;
      clearTimeout(deadlineTimer);
      if (nextTimer !== undefined) clearTimeout(nextTimer);
      activeController?.abort();
    };
  }, [shouldPoll, apiClient, scanId, loadWorkspaceCore]);

  useEffect(() => {
    const controller = new AbortController();
    if (activeTab === 'quality' && typeof apiClient.listScanQualityFindings === 'function') {
      void apiClient
        .listScanQualityFindings(
          scanId,
          {
            page: qualityPage,
            limit: 25,
            dimension: qualityDimension || undefined,
            severity: qualitySeverity || undefined,
          },
          controller.signal,
        )
        .then((res) => {
          if (!controller.signal.aborted) {
            setQualityFindings(res.findings);
            setQualityTotal(res.pagination.total);
            setQualityTotalPages(Math.max(1, res.pagination.totalPages));
          }
        })
        .catch(() => undefined);
    } else if (
      activeTab === 'vulnerabilities' &&
      typeof apiClient.listVulnerabilities === 'function'
    ) {
      void apiClient
        .listVulnerabilities(
          scanId,
          {
            page: vulnPage,
            limit: 20,
            search: vulnSearch.trim() || undefined,
            matchedOnly: vulnMatchedOnly || undefined,
            severity: vulnSeverity || undefined,
            sbomArtifactId: vulnSbomId || undefined,
          },
          controller.signal,
        )
        .then((res) => {
          if (!controller.signal.aborted) {
            setVulns(res.findings);
            setVulnSummary(res.summary);
            setVulnTotal(res.pagination.total);
            setVulnTotalPages(Math.max(1, res.pagination.totalPages));
          }
        })
        .catch(() => undefined);
    } else if (activeTab === 'licenses') {
      if (typeof apiClient.listLicenses === 'function') {
        void apiClient
          .listLicenses(
            scanId,
            {
              page: licensePage,
              limit: 25,
              status: licenseStatus || undefined,
            },
            controller.signal,
          )
          .then((res) => {
            if (!controller.signal.aborted) {
              setLicenses(res.findings);
              setLicenseTotal(res.pagination.total);
              setLicenseTotalPages(Math.max(1, res.pagination.totalPages));
            }
          })
          .catch(() => undefined);
      }
      if (typeof apiClient.listMetadata === 'function') {
        void apiClient
          .listMetadata(
            scanId,
            {
              page: metaPage,
              limit: 25,
              severity: metaSeverity || undefined,
              code: metaCode.trim() || undefined,
            },
            controller.signal,
          )
          .then((res) => {
            if (!controller.signal.aborted) {
              setMetadata(res.findings);
              setMetaTotal(res.pagination.total);
              setMetaTotalPages(Math.max(1, res.pagination.totalPages));
            }
          })
          .catch(() => undefined);
      }
    } else if (
      activeTab === 'recommendations' &&
      latestDecision &&
      latestDecision.status === 'SUCCEEDED' &&
      typeof apiClient.getAssuranceReport === 'function'
    ) {
      Promise.resolve().then(() => {
        if (!controller.signal.aborted) {
          setReportLoading(true);
          setReportError(null);
        }
      });
      void apiClient
        .getAssuranceReport(scanId, latestDecision.id, controller.signal)
        .then((res) => {
          if (!controller.signal.aborted) {
            setReportPreview(res);
            setReportError(null);
          }
        })
        .catch((err: unknown) => {
          if (!controller.signal.aborted) {
            setReportError(
              err instanceof ApiClientError ? err.message : 'Unable to load recommendations.',
            );
          }
        })
        .finally(() => {
          if (!controller.signal.aborted) setReportLoading(false);
        });
    }

    return () => controller.abort();
  }, [
    activeTab,
    apiClient,
    scanId,
    refreshTick,
    qualityPage,
    qualityDimension,
    qualitySeverity,
    vulnPage,
    vulnSearch,
    vulnMatchedOnly,
    vulnSeverity,
    vulnSbomId,
    licensePage,
    licenseStatus,
    metaPage,
    metaSeverity,
    metaCode,
    latestDecision,
  ]);

  async function runAction(label: string, fn: () => Promise<void>) {
    if (actionBusy !== null) return;
    setActionBusy(label);
    setActionNotice(null);
    setError(null);
    try {
      await fn();
      await loadWorkspaceCore();
      setRefreshTick((t) => t + 1);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : `${label} failed.`);
    } finally {
      setActionBusy(null);
    }
  }

  async function handleImportSbom(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file || typeof apiClient.importSbom !== 'function') return;
    if (file.size > MAX_SBOM_BYTES) {
      setError('SBOM file exceeds the 10 MB maximum size limit.');
      return;
    }
    await runAction('Importing SBOM', async () => {
      const res = await apiClient.importSbom!(scanId, file);
      setActionNotice(`Imported ${res.sbom.format} ${res.sbom.specVersion} SBOM.`);
    });
  }

  if (loading && !scanDetail) {
    return (
      <section
        role="status"
        className="rounded-xl border border-slate-200 bg-white p-8 text-center text-sm text-slate-600"
      >
        Loading scan workspace...
      </section>
    );
  }

  if (error && !scanDetail) {
    return (
      <section
        role="alert"
        className="rounded-xl border border-rose-200 bg-rose-50 p-6 text-sm text-rose-900"
      >
        <p className="font-semibold">Unable to load scan workspace</p>
        <p className="mt-1">{error}</p>
        <button
          type="button"
          onClick={() => void loadWorkspaceCore()}
          className="mt-3 rounded-lg bg-rose-700 px-3 py-1.5 text-xs font-semibold text-white"
        >
          Retry
        </button>
      </section>
    );
  }

  if (!scanDetail) return null;

  const { scan } = scanDetail;
  const workflow = computeScanWorkflowEligibility(scan, sboms, scanDetail.eligibility);
  const currentRunnerIndex = RUNNER_STEPS.findIndex((s) => s.key === scan.lifecycleStatus);
  const reachedRunnerIndex =
    scan.lifecycleStatus === 'COMPLETED' ? RUNNER_STEPS.length - 1 : currentRunnerIndex;

  return (
    <div className="min-w-0 space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
            <button
              type="button"
              onClick={() => onNavigate(`/projects/${scan.projectId}`)}
              className="font-medium text-emerald-700 hover:underline"
            >
              ← Project
            </button>
            <span>/</span>
            <span className="font-mono">{scan.id.slice(0, 8)}</span>
          </div>
          <h2 className="mt-1 break-words text-xl font-bold text-slate-900">
            Scan Workspace: {scan.requestedRef}
          </h2>
          <p className="mt-0.5 break-all font-mono text-xs text-slate-600">
            Commit {scan.resolvedCommitSha} • Coverage: {workflow.mixedCoverageLabel}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <StatusBadge status={scan.lifecycleStatus} />
          {latestDecision?.decisionOutcome && (
            <StatusBadge status={latestDecision.decisionOutcome} />
          )}
          {latestDecision?.reliabilityTier && (
            <StatusBadge status={latestDecision.reliabilityTier} variant="tier" />
          )}
        </div>
      </div>

      {/* Pipeline Stepper */}
      <section className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Pipeline Progress
          </h3>
          {(shouldPoll || pollStoppedReason) && (
            <span className="text-xs text-sky-700">
              {pollStoppedReason ??
                `Auto-refreshing every 5s (${pollCount}/${SCAN_MAX_POLL_CYCLES})`}
            </span>
          )}
        </div>
        <ol className="mt-3 grid gap-2 sm:grid-cols-4">
          {RUNNER_STEPS.map((step, idx) => {
            const reached = scan.lifecycleStatus === 'FAILED' ? false : reachedRunnerIndex >= idx;
            return (
              <li
                key={step.key}
                className={`rounded-lg border px-2.5 py-2 text-xs font-medium ${
                  reached
                    ? 'border-emerald-300 bg-emerald-50 text-emerald-900'
                    : 'border-slate-200 bg-slate-50 text-slate-500'
                }`}
              >
                {step.label}
              </li>
            );
          })}
        </ol>

        <div className="mt-2.5 flex flex-wrap gap-2 text-[11px]">
          <span
            className={`rounded border px-2 py-0.5 font-medium ${
              sboms.length > 0
                ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                : 'border-slate-200 bg-slate-50 text-slate-600'
            }`}
          >
            SBOMs: {sboms.length} ingested
          </span>
          <span
            className={`rounded border px-2 py-0.5 font-medium ${
              latestDecision
                ? latestIsCurrent
                  ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                  : 'border-amber-200 bg-amber-50 text-amber-900'
                : 'border-slate-200 bg-slate-50 text-slate-600'
            }`}
          >
            Assurance:{' '}
            {latestDecision
              ? `${latestDecision.decisionOutcome ?? latestDecision.status}${latestIsCurrent ? ' (Current)' : ' (Stale)'}`
              : 'Not evaluated'}
          </span>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={
              !workflow.dispatch.enabled ||
              actionBusy !== null ||
              typeof apiClient.dispatchScan !== 'function'
            }
            title={workflow.dispatch.reason}
            onClick={() =>
              void runAction('Dispatching runner', async () => {
                await apiClient.dispatchScan!(scanId);
                setActionNotice('Runner workflow dispatched.');
              })
            }
            className="rounded-lg bg-slate-900 px-3 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-40"
          >
            Dispatch Runner
          </button>

          <button
            type="button"
            disabled={
              !workflow.reconcile.enabled ||
              actionBusy !== null ||
              typeof apiClient.reconcileScan !== 'function'
            }
            title={workflow.reconcile.reason}
            onClick={() =>
              void runAction('Reconciling runner', async () => {
                await apiClient.reconcileScan!(scanId);
                setActionNotice('Runner status reconciled.');
              })
            }
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40"
          >
            Reconcile Runner
          </button>

          <button
            type="button"
            disabled={
              !workflow.ingestGenerated.enabled ||
              actionBusy !== null ||
              typeof apiClient.ingestGeneratedSboms !== 'function'
            }
            title={workflow.ingestGenerated.reason}
            onClick={() =>
              void runAction('Ingesting generated SBOMs', async () => {
                const res = await apiClient.ingestGeneratedSboms!(scanId);
                setActionNotice(`Ingested ${res.sboms.length} generated SBOM(s).`);
              })
            }
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40"
          >
            Ingest Generated SBOMs
          </button>

          {typeof apiClient.importSbom === 'function' && (
            <label
              title={workflow.importSbom.reason}
              className={`cursor-pointer rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 ${
                actionBusy !== null ? 'pointer-events-none opacity-40' : ''
              }`}
            >
              Import SBOM
              <input
                type="file"
                accept=".json,application/json"
                onChange={(e) => void handleImportSbom(e)}
                disabled={actionBusy !== null}
                className="sr-only"
              />
            </label>
          )}

          <button
            type="button"
            disabled={
              !workflow.analyzeQuality.enabled ||
              actionBusy !== null ||
              typeof apiClient.analyzeScanQuality !== 'function'
            }
            title={workflow.analyzeQuality.reason}
            onClick={() =>
              void runAction('Analyzing SBOM quality', async () => {
                await apiClient.analyzeScanQuality!(scanId);
                setActionNotice('D1–D4 quality analysis completed.');
              })
            }
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40"
          >
            Analyze Quality
          </button>

          <button
            type="button"
            disabled={
              !workflow.analyzeVulnerabilities.enabled ||
              actionBusy !== null ||
              typeof apiClient.analyzeVulnerabilities !== 'function'
            }
            title={workflow.analyzeVulnerabilities.reason}
            onClick={() =>
              void runAction('Analyzing vulnerabilities', async () => {
                await apiClient.analyzeVulnerabilities!(scanId);
                setActionNotice('Vulnerability analysis completed.');
              })
            }
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40"
          >
            Analyze Vulnerabilities
          </button>

          <button
            type="button"
            disabled={
              !workflow.analyzeLicenses.enabled ||
              actionBusy !== null ||
              typeof apiClient.analyzeLicenses !== 'function'
            }
            title={workflow.analyzeLicenses.reason}
            onClick={() =>
              void runAction('Analyzing licenses', async () => {
                await apiClient.analyzeLicenses!(scanId);
                setActionNotice('License analysis completed.');
              })
            }
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40"
          >
            Analyze Licenses
          </button>

          <button
            type="button"
            disabled={
              !workflow.analyzeMetadata.enabled ||
              actionBusy !== null ||
              typeof apiClient.analyzeMetadata !== 'function'
            }
            title={workflow.analyzeMetadata.reason}
            onClick={() =>
              void runAction('Analyzing metadata', async () => {
                await apiClient.analyzeMetadata!(scanId);
                setActionNotice('Metadata analysis completed.');
              })
            }
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40"
          >
            Analyze Metadata
          </button>

          <button
            type="button"
            disabled={
              !workflow.evaluateAssurance.enabled ||
              actionBusy !== null ||
              typeof apiClient.evaluateAssurance !== 'function'
            }
            title={workflow.evaluateAssurance.reason}
            onClick={() =>
              void runAction('Evaluating assurance', async () => {
                await apiClient.evaluateAssurance!(scanId);
                setActionNotice('Assurance decision evaluated.');
              })
            }
            className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-40"
          >
            Evaluate Assurance
          </button>

          <button
            type="button"
            onClick={() => {
              setPollStoppedReason(null);
              setPollError(null);
              setPollCount(0);
              void loadWorkspaceCore().then(() => setRefreshTick((t) => t + 1));
            }}
            disabled={actionBusy !== null}
            className="ml-auto rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            Refresh
          </button>
        </div>

        {workflow.mixedCoverageLabel === 'IMPORTED_ONLY' && (
          <p role="note" className="mt-2 text-xs text-amber-800">
            Imported-only SBOM coverage: vulnerability correlation requires verified generated Grype
            evidence from the trusted runner; license, metadata, quality, and assurance evaluation
            remain available.
          </p>
        )}

        {actionBusy && (
          <p role="status" className="mt-2 text-xs text-sky-700">
            {actionBusy}...
          </p>
        )}
        {actionNotice && (
          <p role="status" className="mt-2 text-xs text-emerald-700">
            {actionNotice}
          </p>
        )}
        {(error || pollError) && (
          <p role="alert" className="mt-2 text-xs text-rose-700">
            {error ?? pollError}
          </p>
        )}
      </section>

      {/* Tabs */}
      <div className="border-b border-slate-200">
        <nav aria-label="Scan workspace tabs" className="-mb-px flex flex-wrap gap-2">
          {(
            [
              ['assurance', 'Assurance'],
              ['sboms', `SBOM Explorer (${sboms.length})`],
              ['quality', 'Reliability (D1–D7)'],
              ['vulnerabilities', 'Vulnerabilities'],
              ['licenses', 'Licenses & Metadata'],
              ['recommendations', 'Recommendations'],
              ['history', `History (${history.length})`],
            ] as const
          ).map(([tabKey, label]) => (
            <button
              key={tabKey}
              type="button"
              onClick={() => setActiveTab(tabKey)}
              className={`border-b-2 px-3 py-2 text-xs font-semibold transition ${
                activeTab === tabKey
                  ? 'border-emerald-600 text-emerald-700'
                  : 'border-transparent text-slate-600 hover:text-slate-900'
              }`}
            >
              {label}
            </button>
          ))}
        </nav>
      </div>

      {/* Tab Content */}
      {activeTab === 'assurance' && (
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          {latestAttempt && latestAttempt.status === 'FAILED' && (
            <div
              role="alert"
              className="mb-4 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-900"
            >
              <strong>Latest evaluation attempt failed:</strong>{' '}
              {latestAttempt.errorCode ?? 'FAILED'} —{' '}
              {latestAttempt.errorMessage ?? 'Assurance evaluation failed.'} (
              {new Date(latestAttempt.startedAt).toLocaleString()})
            </div>
          )}

          {!latestDecision ? (
            <p className="text-sm text-slate-600">
              No successful assurance decision has been evaluated for this scan yet.
            </p>
          ) : (
            <div className="space-y-4">
              {!latestIsCurrent && (
                <div
                  role="note"
                  className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900"
                >
                  <strong>Historical / Stale Decision:</strong> Newer evidence or analyzer runs
                  exist since this evaluation.
                  {staleReasons.length > 0 && (
                    <span className="ml-1 font-mono">({staleReasons.join(', ')})</span>
                  )}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge status={latestDecision.decisionOutcome ?? latestDecision.status} />
                  {latestDecision.reliabilityTier && (
                    <StatusBadge status={latestDecision.reliabilityTier} variant="tier" />
                  )}
                  <StatusBadge status={latestIsCurrent ? 'CURRENT' : 'STALE'} />
                  {latestDecision.knownRiskLevel && (
                    <span className="text-xs text-slate-700">
                      Known Risk: <strong>{latestDecision.knownRiskLevel}</strong>
                    </span>
                  )}
                  {latestDecision.effectiveRiskLevel && (
                    <span className="text-xs text-slate-700">
                      Effective Risk: <strong>{latestDecision.effectiveRiskLevel}</strong>
                    </span>
                  )}
                </div>
                {latestDecision.status === 'SUCCEEDED' && (
                  <button
                    type="button"
                    onClick={() => onNavigate(`/scans/${scanId}/reports/${latestDecision.id}`)}
                    className="rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800"
                  >
                    Open Printable Report
                  </button>
                )}
              </div>

              <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-600">
                <span>
                  Policy: <strong className="font-mono">{latestDecision.policyVersion}</strong>
                </span>
                <span>
                  Evaluated:{' '}
                  <strong>{new Date(latestDecision.evaluationReferenceAt).toLocaleString()}</strong>
                </span>
                {latestDecision.coverageStatus && (
                  <span>
                    Analyzer Coverage:{' '}
                    <strong className="font-mono">{latestDecision.coverageStatus}</strong>
                  </span>
                )}
              </div>

              {latestDecision.triggeredInvariants &&
                latestDecision.triggeredInvariants.length > 0 && (
                  <div>
                    <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
                      Triggered Invariants ({latestDecision.triggeredInvariants.length})
                    </h4>
                    <ul className="mt-1.5 space-y-1.5 text-xs">
                      {latestDecision.triggeredInvariants.map((inv) => (
                        <li
                          key={`${inv.name}:${inv.code}`}
                          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-200 bg-rose-50/70 px-3 py-2"
                        >
                          <div className="min-w-0">
                            <span className="break-all font-mono font-semibold text-rose-900">
                              {inv.code}
                            </span>
                            <p className="text-rose-800">{inv.message}</p>
                          </div>
                          <StatusBadge status={inv.outcome} />
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {latestDecision.dimensionResults.map((dim) => (
                  <div
                    key={dim.dimension}
                    className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="break-words font-semibold text-slate-800">
                        {dim.dimension}
                      </span>
                      <StatusBadge status={dim.status} />
                    </div>
                    <p className="mt-1 text-slate-600">{dim.explanation}</p>
                  </div>
                ))}
              </div>

              {latestDecision.rationale?.reasons && latestDecision.rationale.reasons.length > 0 && (
                <div>
                  <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
                    Rationale Codes
                  </h4>
                  {latestDecision.rationale.summary && (
                    <p className="mt-1 text-xs text-slate-700">
                      {latestDecision.rationale.summary}
                    </p>
                  )}
                  <ul className="mt-1.5 flex flex-wrap gap-1.5">
                    {latestDecision.rationale.reasons.map((code) => (
                      <li
                        key={code}
                        className="break-all rounded bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-800"
                      >
                        {code}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {activeTab === 'sboms' && <SbomExplorer sboms={sboms} apiClient={apiClient} />}

      {activeTab === 'quality' && (
        <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex flex-wrap items-end justify-between gap-3">
            <h3 className="text-sm font-semibold text-slate-900">
              Reliability & Quality Findings ({qualityTotal})
            </h3>
            <div className="flex flex-wrap gap-2 text-xs">
              <select
                aria-label="Filter quality by dimension"
                value={qualityDimension}
                onChange={(e) => {
                  setQualityDimension(e.target.value);
                  setQualityPage(1);
                }}
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
              >
                <option value="">All Dimensions</option>
                <option value="D1_VALIDITY">D1 Validity</option>
                <option value="D2_COMPLETENESS">D2 Completeness</option>
                <option value="D3_IDENTIFIERS">D3 Identifiers</option>
                <option value="D4_GRAPH">D4 Graph</option>
              </select>
              <select
                aria-label="Filter quality by severity"
                value={qualitySeverity}
                onChange={(e) => {
                  setQualitySeverity(e.target.value);
                  setQualityPage(1);
                }}
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
              >
                <option value="">All Severities</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="WARN">WARN</option>
                <option value="INFO">INFO</option>
              </select>
            </div>
          </div>
          {qualityFindings.length === 0 ? (
            <p className="text-xs text-slate-600">No quality findings match the current filter.</p>
          ) : (
            <ul className="divide-y divide-slate-100 text-xs">
              {qualityFindings.map((f) => (
                <li key={f.id} className="flex flex-wrap items-start justify-between gap-2 py-2.5">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="break-all font-mono font-semibold text-slate-900">
                        {f.code}
                      </span>
                      <span className="text-slate-600">({f.dimension})</span>
                      {f.sbomFormat && (
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-700">
                          {f.sbomFormat}
                        </span>
                      )}
                      {f.componentName && (
                        <span className="font-mono text-[11px] text-slate-600">
                          • {f.componentName}
                          {f.componentVersion ? `@${f.componentVersion}` : ''}
                        </span>
                      )}
                    </div>
                    <p className="mt-0.5 text-slate-700">{f.message}</p>
                  </div>
                  <StatusBadge status={f.severity} variant="severity" />
                </li>
              ))}
            </ul>
          )}
          {qualityTotalPages > 1 && (
            <div className="flex items-center gap-2 text-xs">
              <button
                type="button"
                disabled={qualityPage <= 1}
                onClick={() => setQualityPage((p) => Math.max(1, p - 1))}
                className="rounded border border-slate-300 px-2 py-0.5 disabled:opacity-40"
              >
                Prev
              </button>
              <span>
                Page {qualityPage} / {qualityTotalPages} ({qualityTotal} total)
              </span>
              <button
                type="button"
                disabled={qualityPage >= qualityTotalPages}
                onClick={() => setQualityPage((p) => p + 1)}
                className="rounded border border-slate-300 px-2 py-0.5 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          )}
        </section>
      )}

      {activeTab === 'vulnerabilities' && (
        <section className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          {!workflow.analyzeVulnerabilities.enabled && vulns.length === 0 && (
            <div
              role="note"
              className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900"
            >
              <strong>Vulnerability Coverage Unavailable:</strong>{' '}
              {workflow.analyzeVulnerabilities.reason}. Unavailable coverage is not zero
              vulnerabilities.
            </div>
          )}

          {vulnSummary && (
            <div className="flex flex-wrap gap-2 text-xs">
              <span className="rounded bg-slate-100 px-2.5 py-1 font-medium text-slate-800">
                Distinct Advisories: {vulnSummary.distinctAdvisoryCount}
              </span>
              <span className="rounded bg-slate-100 px-2.5 py-1 font-medium text-slate-800">
                Distinct Vuln/Pkg/Version: {vulnSummary.distinctVulnPkgVersionCount}
              </span>
              <span className="rounded bg-slate-100 px-2.5 py-1 font-medium text-slate-800">
                SBOM Component Records: {vulnSummary.affectedComponentRecordCount}
              </span>
              <span className="rounded bg-slate-100 px-2.5 py-1 font-medium text-slate-700">
                Matching Rows: {vulnTotal}
              </span>
            </div>
          )}

          <div className="flex flex-wrap items-end gap-3 text-xs">
            <div>
              <label htmlFor="vuln-search" className="block font-medium text-slate-700">
                Search Advisory / Package
              </label>
              <input
                id="vuln-search"
                type="text"
                value={vulnSearch}
                onChange={(e) => {
                  setVulnSearch(e.target.value);
                  setVulnPage(1);
                }}
                placeholder="CVE, GHSA, or package"
                className="mt-1 rounded-lg border border-slate-300 px-3 py-1.5 text-xs"
              />
            </div>
            <div>
              <label htmlFor="vuln-severity" className="block font-medium text-slate-700">
                Severity
              </label>
              <select
                id="vuln-severity"
                value={vulnSeverity}
                onChange={(e) => {
                  setVulnSeverity(e.target.value);
                  setVulnPage(1);
                }}
                className="mt-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="">All</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
                <option value="UNKNOWN">UNKNOWN</option>
              </select>
            </div>
            {sboms.length > 0 && (
              <div>
                <label htmlFor="vuln-sbom" className="block font-medium text-slate-700">
                  SBOM Artifact
                </label>
                <select
                  id="vuln-sbom"
                  value={vulnSbomId}
                  onChange={(e) => {
                    setVulnSbomId(e.target.value);
                    setVulnPage(1);
                  }}
                  className="mt-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
                >
                  <option value="">All SBOMs</option>
                  {sboms.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.format} ({s.origin}) — {s.id.slice(0, 8)}
                    </option>
                  ))}
                </select>
              </div>
            )}
            <label className="flex items-center gap-1.5 pb-1.5 font-medium text-slate-700">
              <input
                type="checkbox"
                checked={vulnMatchedOnly}
                onChange={(e) => {
                  setVulnMatchedOnly(e.target.checked);
                  setVulnPage(1);
                }}
              />
              Matched to SBOM component only
            </label>
          </div>

          {vulns.length === 0 ? (
            <p className="text-xs text-slate-600">
              No vulnerability findings match the current filter.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="py-1.5 pr-3">Advisory</th>
                    <th className="py-1.5 pr-3">Severity</th>
                    <th className="py-1.5 pr-3">Package</th>
                    <th className="py-1.5 pr-3">SBOM</th>
                    <th className="py-1.5 pr-3">Context</th>
                    <th className="py-1.5">Fix Versions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {vulns.map((v) => (
                    <tr key={v.id}>
                      <td className="py-2 pr-3 font-mono font-semibold text-slate-900">
                        {v.primaryVulnId}
                      </td>
                      <td className="py-2 pr-3">
                        <StatusBadge status={v.severity} variant="severity" />
                      </td>
                      <td className="py-2 pr-3 font-mono text-[11px] text-slate-700">
                        {v.packageName}@{v.installedVersion ?? '—'}
                      </td>
                      <td className="py-2 pr-3 font-mono text-[11px] text-slate-600">
                        {v.sbomFormat
                          ? `${v.sbomFormat}${v.sbomArtifactId ? ` (${v.sbomArtifactId.slice(0, 8)})` : ''}`
                          : v.sbomArtifactId
                            ? v.sbomArtifactId.slice(0, 8)
                            : 'Unmatched'}
                      </td>
                      <td className="py-2 pr-3">
                        <StatusBadge status={v.dependencyContext} />
                      </td>
                      <td className="py-2 text-slate-600">
                        {v.fixedVersions.length > 0 ? v.fixedVersions.join(', ') : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {vulnTotalPages > 1 && (
            <div className="flex items-center gap-2 text-xs">
              <button
                type="button"
                disabled={vulnPage <= 1}
                onClick={() => setVulnPage((p) => Math.max(1, p - 1))}
                className="rounded border border-slate-300 px-2 py-0.5 disabled:opacity-40"
              >
                Prev
              </button>
              <span>
                Page {vulnPage} / {vulnTotalPages} ({vulnTotal} total)
              </span>
              <button
                type="button"
                disabled={vulnPage >= vulnTotalPages}
                onClick={() => setVulnPage((p) => p + 1)}
                className="rounded border border-slate-300 px-2 py-0.5 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          )}
        </section>
      )}

      {activeTab === 'licenses' && (
        <div className="space-y-4">
          <section className="space-y-3 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <h3 className="text-sm font-semibold text-slate-900">
                License Findings ({licenseTotal})
              </h3>
              <select
                aria-label="Filter licenses by status"
                value={licenseStatus}
                onChange={(e) => {
                  setLicenseStatus(e.target.value);
                  setLicensePage(1);
                }}
                className="rounded border border-slate-300 bg-white px-2 py-1 text-xs"
              >
                <option value="">All Statuses</option>
                <option value="CLEAN">CLEAN</option>
                <option value="REVIEW_WARN">REVIEW_WARN</option>
                <option value="RESTRICTED">RESTRICTED</option>
                <option value="UNCERTAIN">UNCERTAIN</option>
              </select>
            </div>
            {licenses.length === 0 ? (
              <p className="text-xs text-slate-600">
                No license findings match the current filter.
              </p>
            ) : (
              <ul className="divide-y divide-slate-100 text-xs">
                {licenses.map((l) => (
                  <li key={l.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="break-all font-mono font-semibold text-slate-900">
                          {l.licenseExpression ??
                            l.concludedLicense ??
                            l.declaredLicense ??
                            'NOASSERTION'}
                        </span>
                        {l.sbomFormat && (
                          <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-700">
                            {l.sbomFormat}
                          </span>
                        )}
                        {l.componentName && (
                          <span className="font-mono text-[11px] text-slate-600">
                            • {l.componentName}
                            {l.componentVersion ? `@${l.componentVersion}` : ''}
                          </span>
                        )}
                      </div>
                      <p className="text-slate-600">{l.reason}</p>
                    </div>
                    <StatusBadge status={l.evaluationStatus} />
                  </li>
                ))}
              </ul>
            )}
            {licenseTotalPages > 1 && (
              <div className="flex items-center gap-2 text-xs">
                <button
                  type="button"
                  disabled={licensePage <= 1}
                  onClick={() => setLicensePage((p) => Math.max(1, p - 1))}
                  className="rounded border border-slate-300 px-2 py-0.5 disabled:opacity-40"
                >
                  Prev
                </button>
                <span>
                  Page {licensePage} / {licenseTotalPages} ({licenseTotal} total)
                </span>
                <button
                  type="button"
                  disabled={licensePage >= licenseTotalPages}
                  onClick={() => setLicensePage((p) => p + 1)}
                  className="rounded border border-slate-300 px-2 py-0.5 disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            )}
          </section>

          <section className="space-y-3 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <h3 className="text-sm font-semibold text-slate-900">
                Metadata & Provenance Findings ({metaTotal})
              </h3>
              <div className="flex flex-wrap gap-2 text-xs">
                <select
                  aria-label="Filter metadata by severity"
                  value={metaSeverity}
                  onChange={(e) => {
                    setMetaSeverity(e.target.value);
                    setMetaPage(1);
                  }}
                  className="rounded border border-slate-300 bg-white px-2 py-1"
                >
                  <option value="">All Severities</option>
                  <option value="WARN">WARN</option>
                  <option value="INFO">INFO</option>
                </select>
                <input
                  aria-label="Filter metadata by code"
                  type="text"
                  value={metaCode}
                  onChange={(e) => {
                    setMetaCode(e.target.value);
                    setMetaPage(1);
                  }}
                  placeholder="Code filter"
                  className="rounded border border-slate-300 px-2 py-1"
                />
              </div>
            </div>
            {metadata.length === 0 ? (
              <p className="text-xs text-slate-600">No metadata findings match the filter.</p>
            ) : (
              <ul className="divide-y divide-slate-100 text-xs">
                {metadata.map((m) => (
                  <li key={m.id} className="flex flex-wrap items-start justify-between gap-2 py-2">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="break-all font-mono font-semibold text-slate-900">
                          {m.code}
                        </span>
                        {m.sbomFormat && (
                          <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-700">
                            {m.sbomFormat}
                          </span>
                        )}
                        {m.componentName && (
                          <span className="font-mono text-[11px] text-slate-600">
                            • {m.componentName}
                            {m.componentVersion ? `@${m.componentVersion}` : ''}
                          </span>
                        )}
                      </div>
                      <p className="text-slate-700">{m.message}</p>
                    </div>
                    <StatusBadge status={m.severity} variant="severity" />
                  </li>
                ))}
              </ul>
            )}
            {metaTotalPages > 1 && (
              <div className="flex items-center gap-2 text-xs">
                <button
                  type="button"
                  disabled={metaPage <= 1}
                  onClick={() => setMetaPage((p) => Math.max(1, p - 1))}
                  className="rounded border border-slate-300 px-2 py-0.5 disabled:opacity-40"
                >
                  Prev
                </button>
                <span>
                  Page {metaPage} / {metaTotalPages} ({metaTotal} total)
                </span>
                <button
                  type="button"
                  disabled={metaPage >= metaTotalPages}
                  onClick={() => setMetaPage((p) => p + 1)}
                  className="rounded border border-slate-300 px-2 py-0.5 disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            )}
          </section>
        </div>
      )}

      {activeTab === 'recommendations' && (
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900">Deterministic Recommendations</h3>
            {latestDecision && !latestIsCurrent && <StatusBadge status="STALE" />}
          </div>
          {!latestDecision || latestDecision.status !== 'SUCCEEDED' ? (
            <p className="mt-2 text-xs text-slate-600">
              Evaluate assurance first to generate deterministic recommendations.
            </p>
          ) : reportError ? (
            <p role="alert" className="mt-2 text-xs text-rose-700">
              {reportError}
            </p>
          ) : reportLoading || !reportPreview ? (
            <p className="mt-2 text-xs text-slate-500">Loading recommendations...</p>
          ) : reportPreview.recommendations.length === 0 ? (
            <p className="mt-2 text-xs text-emerald-700">
              No remediation actions required for this decision.
            </p>
          ) : (
            <div className="mt-3 space-y-3">
              {!latestIsCurrent && (
                <p role="note" className="text-xs text-amber-800">
                  These recommendations reflect the latest successful decision and may be outdated
                  until assurance is re-evaluated.
                </p>
              )}
              <ul className="space-y-3 text-xs">
                {reportPreview.recommendations.map((rec) => (
                  <li key={rec.code} className="rounded-lg border border-slate-200 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-slate-900">{rec.title}</span>
                      <StatusBadge status={rec.severity} variant="severity" />
                    </div>
                    <p className="mt-1 text-slate-700">{rec.guidance}</p>
                    <p className="mt-1 break-all font-mono text-[11px] text-slate-500">
                      Code: {rec.code} • Refs: {rec.evidenceRefs.join(', ')}
                    </p>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      )}

      {activeTab === 'history' && (
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <h3 className="text-sm font-semibold text-slate-900">
            Assurance Evaluation History ({history.length})
          </h3>
          {history.length === 0 ? (
            <p className="mt-2 text-xs text-slate-600">No assurance evaluations recorded yet.</p>
          ) : (
            <ul className="mt-3 divide-y divide-slate-100 text-xs">
              {history.map((d) => (
                <li key={d.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge status={d.decisionOutcome ?? d.status} />
                      {d.reliabilityTier && (
                        <StatusBadge status={d.reliabilityTier} variant="tier" />
                      )}
                      <span className="text-slate-500">
                        {new Date(d.evaluationReferenceAt).toLocaleString()}
                      </span>
                    </div>
                    {d.status === 'FAILED' && (d.errorCode || d.errorMessage) && (
                      <p className="text-rose-700">
                        {d.errorCode ?? 'FAILED'}:{' '}
                        {d.errorMessage ?? 'Assurance evaluation failed.'}
                      </p>
                    )}
                  </div>
                  {d.status === 'SUCCEEDED' ? (
                    <button
                      type="button"
                      onClick={() => onNavigate(`/scans/${scanId}/reports/${d.id}`)}
                      className="rounded border border-slate-300 px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-100"
                    >
                      Open Report
                    </button>
                  ) : (
                    <span className="text-[11px] font-medium text-slate-500">
                      Report unavailable
                    </span>
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
    </div>
  );
}
