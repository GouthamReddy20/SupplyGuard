import { useEffect, useState } from 'react';
import { ApiClientError, type ApiClient } from '../lib/api';
import type { Project } from '../types/api';

export interface DeleteProjectDialogProps {
  readonly project: Project;
  readonly apiClient: ApiClient;
  readonly onCancel: () => void;
  readonly onDeleted: (projectId: string) => void;
}

export function DeleteProjectDialog({
  project,
  apiClient,
  onCancel,
  onDeleted,
}: DeleteProjectDialogProps) {
  const [isDeleting, setIsDeleting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape' && !isDeleting) {
        onCancel();
      }
    }
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isDeleting, onCancel]);

  async function handleConfirmDelete() {
    if (isDeleting) {
      return;
    }
    setErrorMessage(null);
    setIsDeleting(true);
    try {
      await apiClient.deleteProject(project.id);
      onDeleted(project.id);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setErrorMessage(err.message);
      } else {
        setErrorMessage('Unable to delete project. Please try again.');
      }
      setIsDeleting(false);
    }
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="delete-project-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 px-4"
    >
      <div className="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
        <h3 id="delete-project-title" className="text-lg font-semibold text-white">
          Delete Project
        </h3>
        <p className="mt-2 text-sm text-slate-300">
          Are you sure you want to delete{' '}
          <span className="font-semibold text-white">{project.name}</span> ({project.repoOwner}/
          {project.repoName})? This action cannot be undone.
        </p>

        {errorMessage && (
          <div
            role="alert"
            className="mt-4 rounded-lg border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-sm text-rose-200"
          >
            {errorMessage}
          </div>
        )}

        <div className="mt-6 flex justify-end gap-3">
          <button
            type="button"
            onClick={onCancel}
            disabled={isDeleting}
            className="rounded-lg border border-slate-700 px-4 py-2 text-sm font-medium text-slate-300 transition hover:bg-slate-800 disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={() => void handleConfirmDelete()}
            disabled={isDeleting}
            className="rounded-lg bg-rose-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-rose-500 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {isDeleting ? 'Deleting...' : 'Confirm Delete'}
          </button>
        </div>
      </div>
    </div>
  );
}
