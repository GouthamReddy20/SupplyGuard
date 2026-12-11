import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import type { FrontendEnvResult } from '../config/env';
import { ApiClientError, type ApiClient } from '../lib/api';
import type { AuthClient, AuthSession } from '../lib/supabase';
import type { AppUser, Project } from '../types/api';

const VALID_ENV: FrontendEnvResult = {
  ok: true,
  config: {
    apiBaseUrl: 'http://localhost:4000/api/v1',
    supabaseUrl: 'https://demo.supabase.co',
    supabaseAnonKey: 'anon-key',
    isProd: false,
  },
};

const USER_A: AppUser = {
  id: 'app-user-a',
  email: 'researcher@example.com',
  displayName: null,
  role: 'RESEARCHER',
};

const SESSION_A: AuthSession = {
  access_token: 'token-a',
  user: { id: 'supa-a', email: USER_A.email },
};

function createAuthenticatedAuthClient(): AuthClient {
  return {
    getSession: vi.fn(async () => ({ data: { session: SESSION_A }, error: null })),
    refreshSession: vi.fn(async () => ({ data: { session: SESSION_A }, error: null })),
    signInWithPassword: vi.fn(async () => ({ data: { session: SESSION_A }, error: null })),
    signOut: vi.fn(async () => ({ error: null })),
    onAuthStateChange: vi.fn(() => ({ unsubscribe: () => undefined })),
  };
}

function makeProject(
  id: string,
  name: string,
  defaultPolicyId: string | null = 'pol-uuid-1',
): Project {
  const [repoOwner = 'org', repoName = name] = name.split('/');
  return {
    id,
    name,
    repoOwner,
    repoName,
    repoUrl: `https://github.com/${repoOwner}/${repoName}`,
    defaultBranch: 'main',
    defaultPolicyId,
    createdAt: '2026-12-10T12:00:00.000Z',
    updatedAt: '2026-12-10T12:00:00.000Z',
  };
}

describe('Project management UI', () => {
  it('displays loading and empty states, then registers a project and handles validation/duplicate errors', async () => {
    const storedProjects: Project[] = [];
    const apiClient: ApiClient = {
      getMe: vi.fn(async () => ({ user: USER_A })),
      listProjects: vi.fn(async () => ({
        items: [...storedProjects],
        pagination: {
          page: 1,
          limit: 10,
          total: storedProjects.length,
          totalPages: storedProjects.length === 0 ? 0 : 1,
        },
      })),
      createProject: vi.fn(async (input) => {
        if (input.repoUrl.includes('duplicate')) {
          throw new ApiClientError(
            409,
            'PROJECT_ALREADY_EXISTS',
            'This repository is already registered for your account.',
          );
        }
        if (input.repoUrl.includes('bad-branch')) {
          throw new ApiClientError(400, 'VALIDATION_ERROR', 'Request validation failed.', [
            { field: 'defaultBranch', issue: 'Branch cannot end with .lock' },
          ]);
        }
        const created = makeProject('proj-1', 'expressjs/express');
        storedProjects.push(created);
        return { project: created };
      }),
      getProject: vi.fn(async () => ({ project: storedProjects[0]! })),
      deleteProject: vi.fn(async () => undefined),
      createScan: vi.fn(async () => {
        throw new Error('unused');
      }),
      listProjectScans: vi.fn(async () => ({
        items: [],
        pagination: { page: 1, limit: 10, total: 0, totalPages: 0 },
      })),
      getScan: vi.fn(async () => {
        throw new Error('unused');
      }),
    };

    render(
      <App
        autoCheckHealth={false}
        envResult={VALID_ENV}
        authClient={createAuthenticatedAuthClient()}
        apiClient={apiClient}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText(/No projects registered yet/i)).toBeInTheDocument();
    });

    // Duplicate error feedback
    fireEvent.change(screen.getByLabelText(/Public GitHub Repository URL/i), {
      target: { value: 'https://github.com/org/duplicate' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Register Project/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(
        'This repository is already registered for your account.',
      );
    });

    // Backend validation detail error feedback
    fireEvent.change(screen.getByLabelText(/Public GitHub Repository URL/i), {
      target: { value: 'https://github.com/org/bad-branch' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Register Project/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Branch cannot end with .lock');
    });

    // Successful creation
    fireEvent.change(screen.getByLabelText(/Public GitHub Repository URL/i), {
      target: { value: 'https://github.com/expressjs/express' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Register Project/i }));

    await waitFor(() => {
      expect(screen.getByText('expressjs/express')).toBeInTheDocument();
      expect(screen.getByText('Default policy assigned')).toBeInTheDocument();
      expect(screen.queryByText('policy_v1')).not.toBeInTheDocument();
    });
  });

  it('supports pagination, neutral policy display, project detail view with 404 handling, and delete confirmation with page decrement', async () => {
    const page1Items = [
      makeProject('proj-1', 'org/repo-one', 'policy-uuid-123'),
      makeProject('proj-2', 'org/repo-two', null),
    ];
    let page2Items = [makeProject('proj-3', 'org/repo-three', 'policy-uuid-456')];

    const apiClient: ApiClient = {
      getMe: vi.fn(async () => ({ user: USER_A })),
      listProjects: vi.fn(async (params) => {
        const page = params?.page ?? 1;
        const items = page === 1 ? page1Items : page2Items;
        const total = page1Items.length + page2Items.length;
        return {
          items,
          pagination: { page, limit: 10, total, totalPages: page2Items.length > 0 ? 2 : 1 },
        };
      }),
      createProject: vi.fn(async () => {
        throw new Error('unused');
      }),
      getProject: vi.fn(async (id) => {
        if (id === 'proj-1') {
          return { project: page1Items[0]! };
        }
        throw new ApiClientError(404, 'PROJECT_NOT_FOUND', 'Project not found.');
      }),
      deleteProject: vi.fn(async (id) => {
        if (id === 'proj-3') {
          page2Items = [];
          return;
        }
        throw new ApiClientError(404, 'PROJECT_NOT_FOUND', 'Project not found.');
      }),
      createScan: vi.fn(async (projectId, input) => ({
        scan: {
          id: 'scan-1',
          projectId,
          requestedRef: input?.ref ?? 'main',
          resolvedCommitSha: 'a'.repeat(40),
          lifecycleStatus: 'QUEUED' as const,
          idempotencyKey: 'idem-1',
          errorCode: null,
          errorMessage: null,
          startedAt: null,
          completedAt: null,
          createdAt: '2026-12-11T00:00:00.000Z',
        },
        deduplicated: false,
      })),
      listProjectScans: vi.fn(async () => ({
        items: [],
        pagination: { page: 1, limit: 10, total: 0, totalPages: 0 },
      })),
      getScan: vi.fn(async () => {
        throw new Error('unused');
      }),
    };

    render(
      <App
        autoCheckHealth={false}
        envResult={VALID_ENV}
        authClient={createAuthenticatedAuthClient()}
        apiClient={apiClient}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText('org/repo-one')).toBeInTheDocument();
      expect(screen.getByText('Default policy assigned')).toBeInTheDocument();
      expect(screen.getByText('No default policy')).toBeInTheDocument();
      expect(screen.getByText('Page 1 of 2')).toBeInTheDocument();
    });

    // Open project detail for proj-1
    const viewButtons = screen.getAllByRole('button', { name: /View Details/i });
    fireEvent.click(viewButtons[0]!);

    await waitFor(() => {
      expect(screen.getByText('policy-uuid-123')).toBeInTheDocument();
      expect(screen.getByRole('heading', { name: /Queue Repository Scan/i })).toBeInTheDocument();
    });

    // Queue a scan from ProjectDetail
    fireEvent.click(screen.getByRole('button', { name: /^Queue Scan$/i }));
    await waitFor(() => {
      expect(screen.getByText(/Queued scan at commit aaaaaaaa/i)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Back to Projects/i }));

    // Paginate to Page 2 and delete the sole item on Page 2
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /^Next$/i })).toBeEnabled();
    });
    fireEvent.click(screen.getByRole('button', { name: /^Next$/i }));

    await waitFor(() => {
      expect(screen.getByText('org/repo-three')).toBeInTheDocument();
      expect(screen.getByText('Page 2 of 2')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /^Delete$/i }));
    const dialog = screen.getByRole('dialog');
    fireEvent.click(within(dialog).getByRole('button', { name: /Confirm Delete/i }));

    // Steps back to Page 1 cleanly after deleting last item on Page 2
    await waitFor(() => {
      expect(apiClient.deleteProject).toHaveBeenCalledWith('proj-3');
      expect(screen.getByText('org/repo-one')).toBeInTheDocument();
      expect(screen.getByText('Page 1 of 1')).toBeInTheDocument();
    });
  });

  it('displays queueing lock, prevents duplicate submissions, shows deduplication notice, and renders Recent Scans', async () => {
    let resolveScan!: (value: Awaited<ReturnType<ApiClient['createScan']>>) => void;
    const pendingScan = new Promise<Awaited<ReturnType<ApiClient['createScan']>>>((res) => {
      resolveScan = res;
    });

    const queuedSha = 'b'.repeat(40);
    const scansList = [
      {
        id: 'scan-1',
        projectId: 'proj-1',
        requestedRef: 'main',
        resolvedCommitSha: queuedSha,
        lifecycleStatus: 'QUEUED' as const,
        idempotencyKey: 'idem-1',
        errorCode: null,
        errorMessage: null,
        startedAt: null,
        completedAt: null,
        createdAt: '2026-12-11T00:00:00.000Z',
      },
    ];

    const apiClient: ApiClient = {
      getMe: vi.fn(async () => ({ user: USER_A })),
      listProjects: vi.fn(async () => ({
        items: [makeProject('proj-1', 'org/repo-one', 'policy-uuid-123')],
        pagination: { page: 1, limit: 10, total: 1, totalPages: 1 },
      })),
      createProject: vi.fn(async () => {
        throw new Error('unused');
      }),
      getProject: vi.fn(async () => ({
        project: makeProject('proj-1', 'org/repo-one', 'policy-uuid-123'),
      })),
      deleteProject: vi.fn(async () => undefined),
      createScan: vi
        .fn<ApiClient['createScan']>()
        .mockReturnValueOnce(pendingScan)
        .mockResolvedValueOnce({
          scan: scansList[0]!,
          deduplicated: true,
          reason: 'ACTIVE_SCAN_EXISTS',
        }),
      listProjectScans: vi.fn(async () => ({
        items: scansList,
        pagination: { page: 1, limit: 10, total: 1, totalPages: 1 },
      })),
      getScan: vi.fn(async () => {
        throw new Error('unused');
      }),
    };

    render(
      <App
        autoCheckHealth={false}
        envResult={VALID_ENV}
        authClient={createAuthenticatedAuthClient()}
        apiClient={apiClient}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText('org/repo-one')).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole('button', { name: /View Details/i }));

    await waitFor(() => {
      expect(screen.getByText(queuedSha)).toBeInTheDocument();
      expect(screen.getByText('QUEUED')).toBeInTheDocument();
    });

    const queueButton = screen.getByRole('button', { name: /^Queue Scan$/i });
    fireEvent.click(queueButton);
    fireEvent.click(queueButton);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Queueing\.\.\./i })).toBeDisabled();
    });
    expect(apiClient.createScan).toHaveBeenCalledTimes(1);

    resolveScan({
      scan: scansList[0]!,
      deduplicated: true,
      reason: 'ACTIVE_SCAN_EXISTS',
    });

    await waitFor(() => {
      expect(screen.getByText(/Existing QUEUED scan reused \(bbbbbbbb\)/i)).toBeInTheDocument();
      expect(screen.getByRole('button', { name: /^Queue Scan$/i })).toBeEnabled();
    });
  });

  it('displays scan queue API error and keeps the UI usable for subsequent retries', async () => {
    const apiClient: ApiClient = {
      getMe: vi.fn(async () => ({ user: USER_A })),
      listProjects: vi.fn(async () => ({
        items: [makeProject('proj-1', 'org/repo-one', 'policy-uuid-123')],
        pagination: { page: 1, limit: 10, total: 1, totalPages: 1 },
      })),
      createProject: vi.fn(async () => {
        throw new Error('unused');
      }),
      getProject: vi.fn(async () => ({
        project: makeProject('proj-1', 'org/repo-one', 'policy-uuid-123'),
      })),
      deleteProject: vi.fn(async () => undefined),
      createScan: vi
        .fn<ApiClient['createScan']>()
        .mockRejectedValueOnce(
          new ApiClientError(503, 'GITHUB_RATE_LIMITED', 'GitHub API rate limit exceeded.'),
        )
        .mockResolvedValueOnce({
          scan: {
            id: 'scan-2',
            projectId: 'proj-1',
            requestedRef: 'main',
            resolvedCommitSha: 'c'.repeat(40),
            lifecycleStatus: 'QUEUED',
            idempotencyKey: 'idem-2',
            errorCode: null,
            errorMessage: null,
            startedAt: null,
            completedAt: null,
            createdAt: '2026-12-11T00:00:00.000Z',
          },
          deduplicated: false,
        }),
      listProjectScans: vi.fn(async () => ({
        items: [],
        pagination: { page: 1, limit: 10, total: 0, totalPages: 0 },
      })),
      getScan: vi.fn(async () => {
        throw new Error('unused');
      }),
    };

    render(
      <App
        autoCheckHealth={false}
        envResult={VALID_ENV}
        authClient={createAuthenticatedAuthClient()}
        apiClient={apiClient}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText('org/repo-one')).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole('button', { name: /View Details/i }));

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /^Queue Scan$/i })).toBeEnabled();
    });

    fireEvent.click(screen.getByRole('button', { name: /^Queue Scan$/i }));
    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('GitHub API rate limit exceeded.');
    });

    // UI remains usable and succeeds on retry
    fireEvent.click(screen.getByRole('button', { name: /^Queue Scan$/i }));
    await waitFor(() => {
      expect(screen.getByText(/Queued scan at commit cccccccc/i)).toBeInTheDocument();
    });
  });
});
