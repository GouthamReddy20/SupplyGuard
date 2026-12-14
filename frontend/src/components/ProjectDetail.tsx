import { useEffect, useState, type FormEvent } from 'react';
import { ApiClientError, type ApiClient } from '../lib/api';
import type { Project, Scan } from '../types/api';
import { ScanSbomPanel } from './ScanSbomPanel';
import { ScanComparisonPanel } from './ScanComparisonPanel';

export interface ProjectDetailProps {
  readonly projectId: string;
  readonly apiClient: ApiClient;
  readonly onBack: () => void;
  readonly onRequestDelete: (project: Project) => void;
  readonly onOpenScan?: (scanId: string) => void;
}

interface ProjectDetailState {
  readonly requestKey: string;
  readonly project: Project | null;
  readonly scans: readonly Scan[];
  readonly errorMessage: string | null;
}

export function ProjectDetail({
  projectId,
  apiClient,
  onBack,
  onRequestDelete,
  onOpenScan,
}: ProjectDetailProps) {
  const [retryCounter, setRetryCounter] = useState(0);
  const [scanRefresh, setScanRefresh] = useState(0);
  const [statusFilter, setStatusFilter] = useState('');
  const requestKey = `${projectId}:${retryCounter}:${scanRefresh}:${statusFilter}`;

  const [state, setState] = useState<ProjectDetailState>({
    requestKey: '',
    project: null,
    scans: [],
    errorMessage: null,
  });

  const [refInput, setRefInput] = useState('');
  const [isQueueing, setIsQueueing] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanNotice, setScanNotice] = useState<string | null>(null);

  const isLoading = state.requestKey !== requestKey;

  useEffect(() => {
    const controller = new AbortController();

    void Promise.all([
      apiClient.getProject(projectId, controller.signal),
      apiClient.listProjectScans(
        projectId,
        statusFilter ? { page: 1, limit: 10, status: statusFilter } : { page: 1, limit: 10 },
        controller.signal,
      ),
    ])
      .then(([projectRes, scansRes]) => {
        if (controller.signal.aborted) {
          return;
        }
        setState({
          requestKey,
          project: projectRes.project,
          scans: scansRes.items,
          errorMessage: null,
        });
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted || (err instanceof Error && err.name === 'AbortError')) {
          return;
        }
        const message =
          err instanceof ApiClientError
            ? err.message
            : 'Unable to load project details. Please try again.';
        setState({
          requestKey,
          project: null,
          scans: [],
          errorMessage: message,
        });
      });

    return () => {
      controller.abort();
    };
  }, [apiClient, projectId, requestKey, statusFilter]);

  async function handleQueueScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (isQueueing || !state.project) {
      return;
    }

    setScanError(null);
    setScanNotice(null);
    setIsQueueing(true);

    const trimmedRef = refInput.trim();
    const idempotencyKey =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `scan-${Date.now()}`;

    try {
      const res = await apiClient.createScan(
        state.project.id,
        trimmedRef ? { ref: trimmedRef } : {},
        idempotencyKey,
      );
      setRefInput('');
      setScanNotice(
        res.deduplicated
          ? `Existing ${res.scan.lifecycleStatus} scan reused (${res.scan.resolvedCommitSha.slice(0, 8)}).`
          : `Queued scan at commit ${res.scan.resolvedCommitSha.slice(0, 8)}.`,
      );
      setScanRefresh((n) => n + 1);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setScanError(err.message);
      } else {
        setScanError('Unable to queue scan. Please try again.');
      }
    } finally {
      setIsQueueing(false);
    }
  }

  return (
    <section
      aria-labelledby="project-detail-heading"
      className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 shadow-lg"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <button
          type="button"
          onClick={onBack}
          className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-slate-800"
        >
          Back to Projects
        </button>

        {state.project && (
          <button
            type="button"
            onClick={() => onRequestDelete(state.project!)}
            className="rounded-lg border border-rose-500/40 px-3 py-1.5 text-xs font-medium text-rose-300 transition hover:bg-rose-950/60"
          >
            Delete Project
          </button>
        )}
      </div>

      {isLoading ? (
        <div role="status" className="mt-6 text-sm text-slate-300">
          Loading project details...
        </div>
      ) : state.errorMessage ? (
        <div
          role="alert"
          className="mt-6 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-rose-500/40 bg-rose-950/40 p-4 text-sm text-rose-200"
        >
          <span>{state.errorMessage}</span>
          <button
            type="button"
            onClick={() => setRetryCounter((n) => n + 1)}
            className="rounded-md border border-rose-400/50 px-3 py-1 text-xs font-medium text-rose-100 hover:bg-rose-900/60"
          >
            Retry
          </button>
        </div>
      ) : state.project ? (
        <div className="mt-5 space-y-6">
          <div>
            <h2 id="project-detail-heading" className="text-xl font-semibold text-white">
              {state.project.name}
            </h2>
            <p className="mt-1 text-sm text-slate-400">
              {state.project.repoOwner}/{state.project.repoName}
            </p>
          </div>

          <dl className="grid gap-4 rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-sm sm:grid-cols-2">
            <div>
              <dt className="text-xs font-medium text-slate-400">Project ID</dt>
              <dd className="mt-1 font-mono text-xs text-slate-200">{state.project.id}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-400">Repository URL</dt>
              <dd className="mt-1 truncate">
                <a
                  href={state.project.repoUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-emerald-400 hover:underline"
                >
                  {state.project.repoUrl}
                </a>
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-400">Repository Owner</dt>
              <dd className="mt-1 text-slate-200">{state.project.repoOwner}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-400">Repository Name</dt>
              <dd className="mt-1 text-slate-200">{state.project.repoName}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-400">Default Branch</dt>
              <dd className="mt-1 text-slate-200">{state.project.defaultBranch}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-400">Default Policy ID</dt>
              <dd className="mt-1 font-mono text-xs text-slate-200">
                {state.project.defaultPolicyId ?? 'None'}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-400">Created At</dt>
              <dd className="mt-1 text-slate-200">
                {new Date(state.project.createdAt).toLocaleString()}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-400">Updated At</dt>
              <dd className="mt-1 text-slate-200">
                {new Date(state.project.updatedAt).toLocaleString()}
              </dd>
            </div>
          </dl>

          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <h3 className="text-sm font-semibold text-white">Queue Repository Scan</h3>
            <p className="mt-1 text-xs text-slate-400">
              Resolve a branch or tag to an immutable commit SHA and queue a scan.
            </p>

            {scanNotice && (
              <div
                role="status"
                className="mt-3 rounded-lg border border-emerald-500/40 bg-emerald-950/40 px-3 py-2 text-xs text-emerald-200"
              >
                {scanNotice}
              </div>
            )}

            {scanError && (
              <div
                role="alert"
                className="mt-3 rounded-lg border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-xs text-rose-200"
              >
                {scanError}
              </div>
            )}

            <form
              onSubmit={(e) => void handleQueueScan(e)}
              className="mt-3 flex flex-wrap items-end gap-3"
            >
              <div className="min-w-[220px] flex-1">
                <label
                  htmlFor="scan-ref-input"
                  className="block text-xs font-medium text-slate-300"
                >
                  Branch or Tag Ref <span className="text-slate-500">(optional)</span>
                </label>
                <input
                  id="scan-ref-input"
                  type="text"
                  value={refInput}
                  onChange={(e) => setRefInput(e.target.value)}
                  disabled={isQueueing}
                  maxLength={255}
                  placeholder={state.project.defaultBranch}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-slate-100 placeholder-slate-500 focus:border-emerald-500 focus:outline-none disabled:opacity-60"
                />
              </div>
              <button
                type="submit"
                disabled={isQueueing}
                className="rounded-lg bg-emerald-600 px-4 py-1.5 text-sm font-semibold text-white transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {isQueueing ? 'Queueing...' : 'Queue Scan'}
              </button>
            </form>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-white">Recent Scans</h3>
              <label className="flex items-center gap-2 text-xs text-slate-300">
                <span>Status:</span>
                <select
                  aria-label="Filter scans by status"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value)}
                  className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100"
                >
                  <option value="">All</option>
                  <option value="QUEUED">Queued</option>
                  <option value="DISPATCHED">Dispatched</option>
                  <option value="RUNNING">Running</option>
                  <option value="COLLECTING_RESULTS">Collecting Results</option>
                  <option value="PROCESSING">Processing</option>
                  <option value="COMPLETED">Completed</option>
                  <option value="FAILED">Failed</option>
                </select>
              </label>
            </div>
            {state.scans.length === 0 ? (
              <p className="mt-2 text-xs text-slate-400">
                No scans queued yet for this repository.
              </p>
            ) : (
              <ul className="mt-3 divide-y divide-slate-800">
                {state.scans.map((scan) => (
                  <li
                    key={scan.id}
                    className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs"
                  >
                    <div className="space-y-0.5">
                      <span className="font-medium text-slate-200">{scan.requestedRef}</span>{' '}
                      <span className="font-mono text-slate-400">{scan.resolvedCommitSha}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="rounded bg-slate-800 px-2 py-0.5 font-medium text-emerald-300">
                        {scan.lifecycleStatus}
                      </span>
                      <span className="text-slate-500">
                        {new Date(scan.createdAt).toLocaleString()}
                      </span>
                      {onOpenScan && (
                        <button
                          type="button"
                          onClick={() => onOpenScan(scan.id)}
                          className="rounded border border-emerald-500/40 bg-emerald-950/40 px-2.5 py-1 font-medium text-emerald-200 hover:bg-emerald-900/50"
                        >
                          Open Workspace
                        </button>
                      )}
                    </div>
                    <div className="w-full">
                      <ScanSbomPanel scanId={scan.id} scan={scan} apiClient={apiClient} />
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <ScanComparisonPanel scans={state.scans} apiClient={apiClient} />
        </div>
      ) : null}
    </section>
  );
}
