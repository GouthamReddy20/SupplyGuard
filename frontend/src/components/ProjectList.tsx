import { useEffect, useState } from 'react';
import { ApiClientError, type ApiClient } from '../lib/api';
import type { PaginationMeta, Project } from '../types/api';

export interface ProjectListProps {
  readonly apiClient: ApiClient;
  readonly page: number;
  readonly refreshToken: number;
  readonly onPageChange: (nextPage: number) => void;
  readonly onSelectProject: (projectId: string) => void;
  readonly onRequestDelete: (project: Project) => void;
  readonly onItemsLoaded?: (itemCount: number) => void;
}

const DEFAULT_PAGE_LIMIT = 10;

interface ProjectListState {
  readonly requestKey: string;
  readonly items: readonly Project[];
  readonly pagination: PaginationMeta;
  readonly errorMessage: string | null;
}

function formatTimestamp(isoString: string): string {
  const parsed = new Date(isoString);
  if (Number.isNaN(parsed.getTime())) {
    return isoString;
  }
  return parsed.toLocaleString();
}

export function ProjectList({
  apiClient,
  page,
  refreshToken,
  onPageChange,
  onSelectProject,
  onRequestDelete,
  onItemsLoaded,
}: ProjectListProps) {
  const [localRetry, setLocalRetry] = useState(0);
  const requestKey = `${page}:${refreshToken}:${localRetry}`;

  const [state, setState] = useState<ProjectListState>({
    requestKey: '',
    items: [],
    pagination: {
      page,
      limit: DEFAULT_PAGE_LIMIT,
      total: 0,
      totalPages: 0,
    },
    errorMessage: null,
  });

  const isLoading = state.requestKey !== requestKey;

  useEffect(() => {
    const controller = new AbortController();

    void apiClient
      .listProjects({ page, limit: DEFAULT_PAGE_LIMIT }, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) {
          return;
        }
        setState({
          requestKey,
          items: res.items,
          pagination: res.pagination,
          errorMessage: null,
        });
        onItemsLoaded?.(res.items.length);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted || (err instanceof Error && err.name === 'AbortError')) {
          return;
        }
        const message =
          err instanceof ApiClientError
            ? err.message
            : 'Unable to load your projects. Please try again.';
        setState((prev) => ({
          ...prev,
          requestKey,
          errorMessage: message,
        }));
      });

    return () => {
      controller.abort();
    };
  }, [apiClient, page, requestKey, onItemsLoaded]);

  return (
    <section
      aria-labelledby="projects-list-heading"
      className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="projects-list-heading" className="text-lg font-semibold text-slate-900">
          Your Projects
        </h2>
        <span className="text-xs text-slate-600">
          {state.pagination.total} {state.pagination.total === 1 ? 'project' : 'projects'}
        </span>
      </div>

      {isLoading ? (
        <div
          role="status"
          className="mt-6 rounded-lg border border-slate-200 bg-slate-50 p-6 text-sm text-slate-700"
        >
          Loading projects...
        </div>
      ) : state.errorMessage ? (
        <div
          role="alert"
          className="mt-6 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-rose-200 bg-rose-50 p-4 text-sm text-rose-900"
        >
          <span>{state.errorMessage}</span>
          <button
            type="button"
            onClick={() => setLocalRetry((n) => n + 1)}
            className="rounded-md border border-rose-300 bg-white px-3 py-1 text-xs font-medium text-rose-800 hover:bg-rose-100"
          >
            Retry
          </button>
        </div>
      ) : state.items.length === 0 ? (
        <div className="mt-6 rounded-lg border border-dashed border-slate-300 bg-slate-50 p-8 text-center text-sm text-slate-600">
          No projects registered yet. Register a public GitHub repository above to get started.
        </div>
      ) : (
        <>
          <ul className="mt-4 divide-y divide-slate-200 rounded-lg border border-slate-200 bg-white">
            {state.items.map((project) => (
              <li
                key={project.id}
                className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="break-words text-sm font-semibold text-slate-900">
                      {project.name}
                    </span>
                    <span className="rounded bg-slate-100 px-2 py-0.5 text-xs text-slate-700">
                      {project.defaultBranch}
                    </span>
                    <span className="rounded border border-slate-200 px-2 py-0.5 text-xs text-slate-600">
                      {project.defaultPolicyId ? 'Default policy assigned' : 'No default policy'}
                    </span>
                  </div>
                  <p className="break-all text-xs text-slate-600">
                    <a
                      href={project.repoUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-emerald-700 hover:underline"
                    >
                      {project.repoUrl}
                    </a>{' '}
                    · Added {formatTimestamp(project.createdAt)}
                  </p>
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  <button
                    type="button"
                    onClick={() => onSelectProject(project.id)}
                    className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-50"
                  >
                    View Details
                  </button>
                  <button
                    type="button"
                    onClick={() => onRequestDelete(project)}
                    className="rounded-lg border border-rose-300 bg-white px-3 py-1.5 text-xs font-medium text-rose-700 transition hover:bg-rose-50"
                  >
                    Delete
                  </button>
                </div>
              </li>
            ))}
          </ul>

          <div className="mt-4 flex items-center justify-between text-xs text-slate-600">
            <span>
              Page {state.pagination.page} of {state.pagination.totalPages}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={state.pagination.page <= 1}
                onClick={() => onPageChange(state.pagination.page - 1)}
                className="rounded-md border border-slate-300 bg-white px-3 py-1 font-medium text-slate-700 transition hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={
                  state.pagination.totalPages === 0 ||
                  state.pagination.page >= state.pagination.totalPages
                }
                onClick={() => onPageChange(state.pagination.page + 1)}
                className="rounded-md border border-slate-300 bg-white px-3 py-1 font-medium text-slate-700 transition hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </>
      )}
    </section>
  );
}
