import { useState, type FormEvent } from 'react';
import { ApiClientError, type ApiClient } from '../lib/api';
import type { Project, ValidationErrorDetail } from '../types/api';

export interface ProjectFormProps {
  readonly apiClient: ApiClient;
  readonly onProjectCreated: (project: Project) => void;
}

export function ProjectForm({ apiClient, onProjectCreated }: ProjectFormProps) {
  const [repoUrl, setRepoUrl] = useState('');
  const [name, setName] = useState('');
  const [defaultBranch, setDefaultBranch] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<readonly ValidationErrorDetail[]>([]);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);
    setFieldErrors([]);
    setSuccessMessage(null);

    const trimmedUrl = repoUrl.trim();
    const trimmedName = name.trim();
    const trimmedBranch = defaultBranch.trim();

    if (!trimmedUrl) {
      setErrorMessage('GitHub repository URL is required.');
      return;
    }
    if (trimmedUrl.length > 2048) {
      setErrorMessage('Repository URL must not exceed 2048 characters.');
      return;
    }
    if (!/^https:\/\/github\.com\/.+/i.test(trimmedUrl)) {
      setErrorMessage('Repository URL must start with https://github.com/<owner>/<repo>.');
      return;
    }
    if (trimmedName.length > 120) {
      setErrorMessage('Project name must not exceed 120 characters.');
      return;
    }
    if (trimmedBranch.length > 255) {
      setErrorMessage('Default branch must not exceed 255 characters.');
      return;
    }

    setIsSubmitting(true);
    try {
      const response = await apiClient.createProject({
        repoUrl: trimmedUrl,
        ...(trimmedName ? { name: trimmedName } : {}),
        ...(trimmedBranch ? { defaultBranch: trimmedBranch } : {}),
      });
      setRepoUrl('');
      setName('');
      setDefaultBranch('');
      setSuccessMessage(`Registered ${response.project.name}.`);
      onProjectCreated(response.project);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setErrorMessage(err.message);
        if (err.details && err.details.length > 0) {
          setFieldErrors(err.details);
        }
      } else {
        setErrorMessage('Unable to register project. Please try again.');
      }
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <section
      aria-labelledby="register-project-heading"
      className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 shadow-lg"
    >
      <h2 id="register-project-heading" className="text-lg font-semibold text-white">
        Register Public GitHub Project
      </h2>
      <p className="mt-1 text-sm text-slate-400">
        Register a public GitHub repository for supply-chain assurance tracking.
      </p>

      {successMessage && (
        <div
          role="status"
          className="mt-4 rounded-lg border border-emerald-500/40 bg-emerald-950/40 px-3 py-2 text-sm text-emerald-200"
        >
          {successMessage}
        </div>
      )}

      {errorMessage && (
        <div
          role="alert"
          className="mt-4 rounded-lg border border-rose-500/40 bg-rose-950/40 px-3 py-2 text-sm text-rose-200"
        >
          <p>{errorMessage}</p>
          {fieldErrors.length > 0 && (
            <ul className="mt-1.5 list-inside list-disc text-xs text-rose-300">
              {fieldErrors.map((detail, idx) => (
                <li key={`${detail.field}-${idx}`}>
                  <span className="font-medium">{detail.field}:</span> {detail.issue}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      <form onSubmit={(e) => void handleSubmit(e)} noValidate className="mt-4 space-y-4">
        <div>
          <label htmlFor="project-repo-url" className="block text-sm font-medium text-slate-300">
            Public GitHub Repository URL <span className="text-rose-400">*</span>
          </label>
          <input
            id="project-repo-url"
            type="url"
            value={repoUrl}
            onChange={(e) => setRepoUrl(e.target.value)}
            disabled={isSubmitting}
            maxLength={2048}
            placeholder="https://github.com/owner/repository"
            className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-emerald-500 focus:outline-none disabled:opacity-60"
          />
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor="project-name" className="block text-sm font-medium text-slate-300">
              Display Name <span className="text-xs text-slate-500">(optional)</span>
            </label>
            <input
              id="project-name"
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              disabled={isSubmitting}
              maxLength={120}
              placeholder="Defaults to owner/repository"
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-emerald-500 focus:outline-none disabled:opacity-60"
            />
          </div>

          <div>
            <label htmlFor="project-branch" className="block text-sm font-medium text-slate-300">
              Default Branch <span className="text-xs text-slate-500">(optional)</span>
            </label>
            <input
              id="project-branch"
              type="text"
              value={defaultBranch}
              onChange={(e) => setDefaultBranch(e.target.value)}
              disabled={isSubmitting}
              maxLength={255}
              placeholder="main"
              className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-emerald-500 focus:outline-none disabled:opacity-60"
            />
          </div>
        </div>

        <button
          type="submit"
          disabled={isSubmitting}
          className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {isSubmitting ? 'Registering...' : 'Register Project'}
        </button>
      </form>
    </section>
  );
}
