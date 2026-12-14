import { useEffect, useState, type FormEvent } from 'react';
import { ApiClientError, type ApiClient } from '../lib/api';
import type { Project, Scan } from '../types/api';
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
      className="min-w-0 rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <button
          type="button"
          onClick={onBack}
          className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-50"
        >
          Back to Projects
        </button>

        {state.project && (
          <button
            type="button"
            onClick={() => onRequestDelete(state.project!)}
            className="rounded-lg border border-rose-300 bg-white px-3 py-1.5 text-xs font-medium text-rose-700 transition hover:bg-rose-50"
          >
            Delete Project
          </button>
        )}
      </div>

      {isLoading ? (
        <div role="status" className="mt-6 text-sm text-slate-600">
          Loading project details...
        </div>
      ) : state.errorMessage ? (
        <div
          role="alert"
          className="mt-6 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-rose-200 bg-rose-50 p-4 text-sm text-rose-900"
        >
          <span>{state.errorMessage}</span>
          <button
            type="button"
            onClick={() => setRetryCounter((n) => n + 1)}
            className="rounded-md border border-rose-300 bg-white px-3 py-1 text-xs font-medium text-rose-800 hover:bg-rose-100"
          >
            Retry
          </button>
        </div>
      ) : state.project ? (
        <div className="mt-5 space-y-6">
          <div>
            <h2
              id="project-detail-heading"
              className="break-words text-xl font-semibold text-slate-900"
            >
              {state.project.name}
            </h2>
            <p className="mt-1 text-sm text-slate-600">
              {state.project.repoOwner}/{state.project.repoName}
            </p>
          </div>

          <dl className="grid gap-4 rounded-lg border border-slate-200 bg-slate-50 p-4 text-sm sm:grid-cols-2">
            <div>
              <dt className="text-xs font-medium text-slate-500">Project ID</dt>
              <dd className="mt-1 break-all font-mono text-xs text-slate-900">
                {state.project.id}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-500">Repository URL</dt>
              <dd className="mt-1 break-all">
                <a
                  href={state.project.repoUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-emerald-700 hover:underline"
                >
                  {state.project.repoUrl}
                </a>
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-500">Repository Owner</dt>
              <dd className="mt-1 text-slate-900">{state.project.repoOwner}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-500">Repository Name</dt>
              <dd className="mt-1 text-slate-900">{state.project.repoName}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-500">Default Branch</dt>
              <dd className="mt-1 text-slate-900">{state.project.defaultBranch}</dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-500">Default Policy ID</dt>
              <dd className="mt-1 break-all font-mono text-xs text-slate-900">
                {state.project.defaultPolicyId ?? 'None'}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-500">Created At</dt>
              <dd className="mt-1 text-slate-900">
                {new Date(state.project.createdAt).toLocaleString()}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-500">Updated At</dt>
              <dd className="mt-1 text-slate-900">
                {new Date(state.project.updatedAt).toLocaleString()}
              </dd>
            </div>
          </dl>

          <div className="rounded-lg border border-slate-200 bg-slate-50 p-4">
            <h3 className="text-sm font-semibold text-slate-900">Queue Repository Scan</h3>
            <p className="mt-1 text-xs text-slate-600">
              Resolve a branch or tag to an immutable commit SHA and queue a scan.
            </p>

            {scanNotice && (
              <div
                role="status"
                className="mt-3 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900"
              >
                {scanNotice}
              </div>
            )}

            {scanError && (
              <div
                role="alert"
                className="mt-3 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-900"
              >
                {scanError}
              </div>
            )}

            <form
              onSubmit={(e) => void handleQueueScan(e)}
              className="mt-3 flex flex-wrap items-end gap-3"
            >
              <div className="min-w-[200px] flex-1">
                <label
                  htmlFor="scan-ref-input"
                  className="block text-xs font-medium text-slate-700"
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
                  className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 placeholder-slate-400 focus:border-emerald-600 focus:outline-none disabled:opacity-60"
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

          <div className="rounded-lg border border-slate-200 bg-slate-50 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-900">Recent Scans</h3>
              <label className="flex items-center gap-2 text-xs text-slate-700">
                <span>Status:</span>
                <select
                  aria-label="Filter scans by status"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value)}
                  className="rounded border border-slate-300 bg-white px-2 py-1 text-xs text-slate-900"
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
              <p className="mt-2 text-xs text-slate-600">
                No scans queued yet for this repository.
              </p>
            ) : (
              <ul className="mt-3 divide-y divide-slate-200">
                {state.scans.map((scan) => (
                  <li
                    key={scan.id}
                    className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <span className="font-medium text-slate-900">{scan.requestedRef}</span>{' '}
                      <span className="break-all font-mono text-slate-600">
                        {scan.resolvedCommitSha}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-medium text-emerald-800">
                        {scan.lifecycleStatus}
                      </span>
                      <span className="text-slate-500">
                        {new Date(scan.createdAt).toLocaleString()}
                      </span>
                      {onOpenScan && (
                        <button
                          type="button"
                          onClick={() => onOpenScan(scan.id)}
                          className="rounded border border-emerald-600 bg-emerald-600 px-2.5 py-1 font-medium text-white hover:bg-emerald-500"
                        >
                          Open Workspace
                        </button>
                      )}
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
