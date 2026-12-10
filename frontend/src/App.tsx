import { useCallback, useState } from 'react';
import { useAuth } from './auth/AuthContext';
import { AuthProvider } from './auth/AuthProvider';
import { AuthForm } from './components/AuthForm';
import { BackendStatusBadge } from './components/BackendStatusBadge';
import { DeleteProjectDialog } from './components/DeleteProjectDialog';
import { ProjectDetail } from './components/ProjectDetail';
import { ProjectForm } from './components/ProjectForm';
import { ProjectList } from './components/ProjectList';
import { frontendEnv, type FrontendEnvResult } from './config/env';
import type { ApiClient } from './lib/api';
import type { HealthResult } from './lib/health';
import type { AuthClient } from './lib/supabase';
import type { Project } from './types/api';

export interface AppProps {
  readonly autoCheckHealth?: boolean;
  readonly healthFetcher?: () => Promise<HealthResult>;
  readonly envResult?: FrontendEnvResult;
  readonly authClient?: AuthClient;
  readonly apiClient?: ApiClient;
}

interface WorkspaceProps {
  readonly apiClient: ApiClient;
}

function AuthenticatedProjectsWorkspace({ apiClient }: WorkspaceProps) {
  const [page, setPage] = useState(1);
  const [refreshToken, setRefreshToken] = useState(0);
  const [currentPageItemCount, setCurrentPageItemCount] = useState(0);
  const [selectedProjectId, setSelectedProjectId] = useState<string | null>(null);
  const [projectPendingDelete, setProjectPendingDelete] = useState<Project | null>(null);

  const handleProjectCreated = useCallback(() => {
    setSelectedProjectId(null);
    setPage(1);
    setRefreshToken((n) => n + 1);
  }, []);

  const handleProjectDeleted = useCallback(
    (deletedId: string) => {
      setProjectPendingDelete(null);
      if (selectedProjectId === deletedId) {
        setSelectedProjectId(null);
      }
      if (page > 1 && currentPageItemCount <= 1) {
        setPage((p) => Math.max(1, p - 1));
      } else {
        setRefreshToken((n) => n + 1);
      }
    },
    [selectedProjectId, page, currentPageItemCount],
  );

  return (
    <div className="space-y-6">
      {selectedProjectId === null ? (
        <>
          <ProjectForm apiClient={apiClient} onProjectCreated={handleProjectCreated} />
          <ProjectList
            apiClient={apiClient}
            page={page}
            refreshToken={refreshToken}
            onPageChange={setPage}
            onSelectProject={setSelectedProjectId}
            onRequestDelete={setProjectPendingDelete}
            onItemsLoaded={setCurrentPageItemCount}
          />
        </>
      ) : (
        <ProjectDetail
          projectId={selectedProjectId}
          apiClient={apiClient}
          onBack={() => setSelectedProjectId(null)}
          onRequestDelete={setProjectPendingDelete}
        />
      )}

      {projectPendingDelete && (
        <DeleteProjectDialog
          project={projectPendingDelete}
          apiClient={apiClient}
          onCancel={() => setProjectPendingDelete(null)}
          onDeleted={handleProjectDeleted}
        />
      )}
    </div>
  );
}

interface AppShellProps {
  readonly apiBaseUrl: string;
  readonly autoCheckHealth: boolean;
  readonly healthFetcher?: () => Promise<HealthResult>;
}

function AppShell({ apiBaseUrl, autoCheckHealth, healthFetcher }: AppShellProps) {
  const { authStatus, user, apiClient, configErrors, backendError, signOut, retryProfileSync } =
    useAuth();

  return (
    <main className="mx-auto min-h-screen max-w-4xl px-6 py-8">
      <header className="mb-8 flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-6">
        <div>
          <p className="text-xs font-semibold tracking-wider text-emerald-400 uppercase">
            SupplyGuard Assurance Platform
          </p>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-white">SupplyGuard</h1>
          <p className="mt-0.5 text-xs text-slate-400">
            Risk-Aware Software Supply Chain Assurance
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <BackendStatusBadge
            apiBaseUrl={apiBaseUrl}
            autoCheckHealth={autoCheckHealth}
            healthFetcher={healthFetcher}
          />
          {authStatus === 'authenticated' && user && (
            <div className="flex items-center gap-3 rounded-lg border border-slate-800 bg-slate-900/80 px-3 py-1.5 text-xs">
              <span className="text-slate-200">{user.email}</span>
              <span className="rounded bg-slate-800 px-1.5 py-0.5 font-medium text-emerald-300">
                {user.role}
              </span>
              <button
                type="button"
                onClick={() => void signOut()}
                className="font-medium text-slate-300 transition hover:text-white"
              >
                Sign out
              </button>
            </div>
          )}
        </div>
      </header>

      {authStatus === 'initializing' && (
        <section
          role="status"
          className="rounded-xl border border-slate-800 bg-slate-900/70 p-8 text-center text-sm text-slate-300"
        >
          Initializing SupplyGuard session...
        </section>
      )}

      {authStatus === 'unconfigured' && (
        <section
          role="alert"
          className="rounded-xl border border-amber-500/40 bg-amber-950/30 p-6 text-sm text-amber-100"
        >
          <h2 className="text-base font-semibold text-white">
            Authentication Provider Not Configured
          </h2>
          <p className="mt-1 text-amber-200/90">
            Configure public Supabase environment variables in{' '}
            <code className="rounded bg-slate-900 px-1.5 py-0.5 text-xs">frontend/.env</code> to
            enable sign-in.
          </p>
          {configErrors.length > 0 && (
            <ul className="mt-3 list-inside list-disc text-xs text-amber-200">
              {configErrors.map((err) => (
                <li key={err}>{err}</li>
              ))}
            </ul>
          )}
        </section>
      )}

      {authStatus === 'unauthenticated' && <AuthForm />}

      {authStatus === 'backend_error' && (
        <section
          role="alert"
          className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-6 text-sm text-rose-100"
        >
          <h2 className="text-base font-semibold text-white">Unable to Verify Profile</h2>
          <p className="mt-1 text-rose-200">
            {backendError ?? 'Backend profile synchronization failed.'}
          </p>
          <div className="mt-4 flex gap-3">
            <button
              type="button"
              onClick={retryProfileSync}
              className="rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
            >
              Retry
            </button>
            <button
              type="button"
              onClick={() => void signOut()}
              className="rounded-lg border border-slate-700 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              Sign out
            </button>
          </div>
        </section>
      )}

      {authStatus === 'authenticated' && user && apiClient && (
        <AuthenticatedProjectsWorkspace key={user.id} apiClient={apiClient} />
      )}
    </main>
  );
}

export function App({
  autoCheckHealth = true,
  healthFetcher,
  envResult = frontendEnv,
  authClient,
  apiClient,
}: AppProps) {
  const apiBaseUrl = envResult.ok ? envResult.config.apiBaseUrl : envResult.apiBaseUrl;

  return (
    <AuthProvider envResult={envResult} authClient={authClient} apiClient={apiClient}>
      <AppShell
        apiBaseUrl={apiBaseUrl}
        autoCheckHealth={autoCheckHealth}
        healthFetcher={healthFetcher}
      />
    </AuthProvider>
  );
}
