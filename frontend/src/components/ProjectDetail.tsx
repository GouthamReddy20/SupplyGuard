import { useEffect, useState } from 'react';
import { ApiClientError, type ApiClient } from '../lib/api';
import type { Project } from '../types/api';

export interface ProjectDetailProps {
  readonly projectId: string;
  readonly apiClient: ApiClient;
  readonly onBack: () => void;
  readonly onRequestDelete: (project: Project) => void;
}

interface ProjectDetailState {
  readonly requestKey: string;
  readonly project: Project | null;
  readonly errorMessage: string | null;
}

export function ProjectDetail({
  projectId,
  apiClient,
  onBack,
  onRequestDelete,
}: ProjectDetailProps) {
  const [retryCounter, setRetryCounter] = useState(0);
  const requestKey = `${projectId}:${retryCounter}`;

  const [state, setState] = useState<ProjectDetailState>({
    requestKey: '',
    project: null,
    errorMessage: null,
  });

  const isLoading = state.requestKey !== requestKey;

  useEffect(() => {
    const controller = new AbortController();

    void apiClient
      .getProject(projectId, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) {
          return;
        }
        setState({
          requestKey,
          project: res.project,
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
          errorMessage: message,
        });
      });

    return () => {
      controller.abort();
    };
  }, [apiClient, projectId, requestKey]);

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
        <div className="mt-5 space-y-5">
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

          <div className="rounded-lg border border-slate-800 bg-slate-950/40 p-4 text-xs text-slate-400">
            Repository scanning, SBOM analysis, and assurance decisions will be integrated in Phases
            4–10.
          </div>
        </div>
      ) : null}
    </section>
  );
}
