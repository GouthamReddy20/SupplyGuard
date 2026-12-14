import { useCallback, useEffect, useState } from 'react';
import { useAuth } from './auth/AuthContext';
import { AuthProvider } from './auth/AuthProvider';
import { AssuranceReportView } from './components/AssuranceReportView';
import { AuthForm } from './components/AuthForm';
import { BackendStatusBadge } from './components/BackendStatusBadge';
import { DeleteProjectDialog } from './components/DeleteProjectDialog';
import { OverviewDashboard } from './components/OverviewDashboard';
import { ProjectDetail } from './components/ProjectDetail';
import { ProjectForm } from './components/ProjectForm';
import { ProjectList } from './components/ProjectList';
import { ScanWorkspace } from './components/ScanWorkspace';
import { frontendEnv, type FrontendEnvResult } from './config/env';
import type { ApiClient } from './lib/api';
import type { HealthResult } from './lib/health';
import type { AuthClient } from './lib/supabase';
import type { Project } from './types/api';

import { isUuid, parseRoute, sanitizeReturnToPath } from './lib/routing';

export interface AppProps {
  readonly autoCheckHealth?: boolean;
  readonly healthFetcher?: () => Promise<HealthResult>;
  readonly envResult?: FrontendEnvResult;
  readonly authClient?: AuthClient;
  readonly apiClient?: ApiClient;
}

interface WorkspaceProps {
  readonly apiClient: ApiClient;
  readonly selectedProjectId?: string | null;
  readonly onNavigate?: (path: string) => void;
}

function AuthenticatedProjectsWorkspace({
  apiClient,
  selectedProjectId: externalSelectedProjectId = null,
  onNavigate,
}: WorkspaceProps) {
  const [page, setPage] = useState(1);
  const [refreshToken, setRefreshToken] = useState(0);
  const [currentPageItemCount, setCurrentPageItemCount] = useState(0);
  const [localSelectedProjectId, setLocalSelectedProjectId] = useState<string | null>(null);
  const [projectPendingDelete, setProjectPendingDelete] = useState<Project | null>(null);

  const selectedProjectId = externalSelectedProjectId ?? localSelectedProjectId;

  const handleSelectProject = useCallback(
    (id: string) => {
      if (onNavigate && isUuid(id)) {
        onNavigate(`/projects/${id}`);
      } else {
        setLocalSelectedProjectId(id);
      }
    },
    [onNavigate],
  );

  const handleBack = useCallback(() => {
    if (externalSelectedProjectId && onNavigate) {
      onNavigate('/projects');
    } else {
      setLocalSelectedProjectId(null);
    }
  }, [externalSelectedProjectId, onNavigate]);

  const handleProjectCreated = useCallback(() => {
    setLocalSelectedProjectId(null);
    setPage(1);
    setRefreshToken((n) => n + 1);
  }, []);

  const handleProjectDeleted = useCallback(
    (deletedId: string) => {
      setProjectPendingDelete(null);
      if (localSelectedProjectId === deletedId) {
        setLocalSelectedProjectId(null);
      }
      if (externalSelectedProjectId === deletedId && onNavigate) {
        onNavigate('/projects');
      }
      if (page > 1 && currentPageItemCount <= 1) {
        setPage((p) => Math.max(1, p - 1));
      } else {
        setRefreshToken((n) => n + 1);
      }
    },
    [localSelectedProjectId, externalSelectedProjectId, onNavigate, page, currentPageItemCount],
  );

  return (
    <div className="space-y-6 rounded-xl bg-slate-950 p-5 text-slate-100">
      {selectedProjectId === null ? (
        <>
          <ProjectForm apiClient={apiClient} onProjectCreated={handleProjectCreated} />
          <ProjectList
            apiClient={apiClient}
            page={page}
            refreshToken={refreshToken}
            onPageChange={setPage}
            onSelectProject={handleSelectProject}
            onRequestDelete={setProjectPendingDelete}
            onItemsLoaded={setCurrentPageItemCount}
          />
        </>
      ) : (
        <ProjectDetail
          projectId={selectedProjectId}
          apiClient={apiClient}
          onBack={handleBack}
          onRequestDelete={setProjectPendingDelete}
          onOpenScan={onNavigate ? (scanId) => onNavigate(`/scans/${scanId}`) : undefined}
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

  const [locationPath, setLocationPath] = useState(() =>
    typeof window !== 'undefined' ? window.location.pathname + window.location.search : '/',
  );
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const navigate = useCallback((targetPath: string) => {
    const safePath = targetPath.startsWith('/') ? targetPath : `/${targetPath}`;
    if (typeof window !== 'undefined') {
      window.history.pushState({}, '', safePath);
      setLocationPath(window.location.pathname + window.location.search);
    } else {
      setLocationPath(safePath);
    }
    setMobileMenuOpen(false);
  }, []);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const onPopState = () => {
      setLocationPath(window.location.pathname + window.location.search);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const route = parseRoute(locationPath);

  // If authenticated and currently on /login, redirect to sanitized returnTo or /
  useEffect(() => {
    if (authStatus === 'authenticated' && route.name === 'login' && typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      const returnTo = sanitizeReturnToPath(params.get('returnTo'));
      const timer = setTimeout(() => navigate(returnTo), 0);
      return () => clearTimeout(timer);
    }
    return undefined;
  }, [authStatus, route.name, navigate]);

  const isLegacyMockMode =
    authStatus === 'authenticated' &&
    apiClient !== null &&
    typeof apiClient.getDashboardOverview !== 'function';

  // Legacy test-compatible shell when unauthenticated or in legacy Phase 4 mock mode
  if (authStatus !== 'authenticated' || isLegacyMockMode) {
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

  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900">
      {/* Desktop Sidebar */}
      <aside
        data-print-hidden="true"
        className="hidden w-64 shrink-0 flex-col border-r border-slate-800 bg-slate-950 text-slate-100 md:flex"
      >
        <div className="border-b border-slate-800 px-5 py-5">
          <p className="text-[11px] font-semibold tracking-wider text-emerald-400 uppercase">
            SupplyGuard
          </p>
          <h1 className="mt-0.5 text-lg font-bold text-white">Assurance Console</h1>
        </div>

        <nav aria-label="Primary Navigation" className="flex-1 space-y-1 px-3 py-4 text-xs">
          <SidebarButton
            active={route.name === 'overview'}
            onClick={() => navigate('/')}
            label="Overview"
          />
          <SidebarButton
            active={route.name === 'projects' || route.name === 'project_detail'}
            onClick={() => navigate('/projects')}
            label="Projects"
          />
        </nav>

        {user && (
          <div className="border-t border-slate-800 p-4 text-xs">
            <p className="truncate font-medium text-slate-200">{user.email}</p>
            <p className="mt-0.5 text-[11px] text-emerald-400">{user.role}</p>
            <button
              type="button"
              onClick={() => void signOut()}
              className="mt-3 w-full rounded-lg border border-slate-700 px-3 py-1.5 text-left font-medium text-slate-300 hover:bg-slate-900 hover:text-white"
            >
              Sign out
            </button>
          </div>
        )}
      </aside>

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header
          data-print-hidden="true"
          className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 bg-white px-4 py-3 md:px-6"
        >
          <div className="flex items-center gap-3">
            <button
              type="button"
              aria-label="Toggle navigation menu"
              onClick={() => setMobileMenuOpen((v) => !v)}
              className="rounded-lg border border-slate-300 px-2.5 py-1 text-xs font-semibold text-slate-700 md:hidden"
            >
              Menu
            </button>
            <span className="text-xs font-medium text-slate-500">
              Risk-Aware Software Supply Chain Assurance
            </span>
          </div>

          <BackendStatusBadge
            apiBaseUrl={apiBaseUrl}
            autoCheckHealth={autoCheckHealth}
            healthFetcher={healthFetcher}
          />
        </header>

        {mobileMenuOpen && (
          <nav
            data-print-hidden="true"
            aria-label="Mobile Navigation"
            className="border-b border-slate-800 bg-slate-950 px-4 py-3 text-xs text-slate-100 md:hidden"
          >
            <div className="flex flex-col gap-1">
              <SidebarButton
                active={route.name === 'overview'}
                onClick={() => navigate('/')}
                label="Overview"
              />
              <SidebarButton
                active={route.name === 'projects' || route.name === 'project_detail'}
                onClick={() => navigate('/projects')}
                label="Projects"
              />
              {user && (
                <button
                  type="button"
                  onClick={() => void signOut()}
                  className="mt-2 rounded-lg border border-slate-700 px-3 py-1.5 text-left text-slate-300"
                >
                  Sign out ({user.email})
                </button>
              )}
            </div>
          </nav>
        )}

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 md:px-6">
          {user && apiClient && route.name === 'overview' && (
            <OverviewDashboard apiClient={apiClient} onNavigate={navigate} />
          )}

          {user && apiClient && route.name === 'projects' && (
            <AuthenticatedProjectsWorkspace
              key={user.id}
              apiClient={apiClient}
              onNavigate={navigate}
            />
          )}

          {user && apiClient && route.name === 'project_detail' && (
            <AuthenticatedProjectsWorkspace
              key={`${user.id}:${route.projectId}`}
              apiClient={apiClient}
              selectedProjectId={route.projectId}
              onNavigate={navigate}
            />
          )}

          {user && apiClient && route.name === 'scan_workspace' && (
            <ScanWorkspace scanId={route.scanId} apiClient={apiClient} onNavigate={navigate} />
          )}

          {user && apiClient && route.name === 'assurance_report' && (
            <AssuranceReportView
              scanId={route.scanId}
              decisionId={route.decisionId}
              apiClient={apiClient}
              onNavigate={navigate}
            />
          )}

          {route.name === 'not_found' && (
            <section className="rounded-xl border border-slate-200 bg-white p-8 text-center shadow-sm">
              <h2 className="text-lg font-bold text-slate-900">Page Not Found</h2>
              <p className="mt-1 text-xs text-slate-600">
                The requested path <code className="font-mono">{route.path}</code> is invalid or
                unavailable.
              </p>
              <button
                type="button"
                onClick={() => navigate('/')}
                className="mt-4 rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800"
              >
                Return to Overview
              </button>
            </section>
          )}
        </main>
      </div>
    </div>
  );
}

function SidebarButton({
  active,
  onClick,
  label,
}: {
  readonly active: boolean;
  readonly onClick: () => void;
  readonly label: string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`w-full rounded-lg px-3 py-2 text-left font-medium transition ${
        active
          ? 'bg-emerald-600/20 text-emerald-300'
          : 'text-slate-300 hover:bg-slate-900 hover:text-white'
      }`}
    >
      {label}
    </button>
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
