import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import type { FrontendEnvResult } from '../config/env';
import { ApiClientError, type ApiClient } from '../lib/api';
import type { AuthChangeEvent, AuthClient, AuthSession } from '../lib/supabase';
import type { AppUser } from '../types/api';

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
  email: 'usera@example.com',
  displayName: null,
  role: 'RESEARCHER',
};

const USER_B: AppUser = {
  id: 'app-user-b',
  email: 'userb@example.com',
  displayName: null,
  role: 'RESEARCHER',
};

const SESSION_A: AuthSession = {
  access_token: 'token-a-1',
  user: { id: 'supa-a', email: 'usera@example.com' },
};

const SESSION_A_REFRESHED: AuthSession = {
  access_token: 'token-a-2',
  user: { id: 'supa-a', email: 'usera@example.com' },
};

const SESSION_B: AuthSession = {
  access_token: 'token-b-1',
  user: { id: 'supa-b', email: 'userb@example.com' },
};

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function createMockAuthClient(initialSession: AuthSession | null = null) {
  let listener: ((event: AuthChangeEvent, session: AuthSession | null) => void) | null = null;
  let currentSession = initialSession;

  const authClient: AuthClient = {
    getSession: vi.fn(async () => ({
      data: { session: currentSession },
      error: null,
    })),
    refreshSession: vi.fn(async () => ({
      data: { session: currentSession },
      error: null,
    })),
    signInWithPassword: vi.fn(async ({ email }) => {
      currentSession =
        email === USER_A.email ? SESSION_A : email === USER_B.email ? SESSION_B : null;
      if (!currentSession) {
        return { data: { session: null }, error: { message: 'Invalid login credentials' } };
      }
      listener?.('SIGNED_IN', currentSession);
      return { data: { session: currentSession }, error: null };
    }),
    signOut: vi.fn(async () => {
      currentSession = null;
      listener?.('SIGNED_OUT', null);
      return { error: null };
    }),
    onAuthStateChange: vi.fn((cb) => {
      listener = cb;
      return {
        unsubscribe: () => {
          listener = null;
        },
      };
    }),
  };

  return {
    authClient,
    emit(event: AuthChangeEvent, session: AuthSession | null) {
      currentSession = session;
      listener?.(event, session);
    },
  };
}

function createMockApiClient(overrides: Partial<ApiClient> = {}): ApiClient {
  return {
    getMe: vi.fn(async () => ({ user: USER_A })),
    listProjects: vi.fn(async () => ({
      items: [],
      pagination: { page: 1, limit: 10, total: 0, totalPages: 0 },
    })),
    createProject: vi.fn(async () => {
      throw new Error('unused');
    }),
    getProject: vi.fn(async () => {
      throw new Error('unused');
    }),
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
    ...overrides,
  };
}

describe('Authentication lifecycle & concurrency', () => {
  it('renders Sign-In-only UI without public sign-up, handles invalid credentials, and signs in cleanly', async () => {
    const { authClient } = createMockAuthClient(null);
    const apiClient = createMockApiClient();

    render(
      <App
        autoCheckHealth={false}
        envResult={VALID_ENV}
        authClient={authClient}
        apiClient={apiClient}
      />,
    );

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /Sign in to SupplyGuard/i })).toBeInTheDocument();
    });
    expect(
      screen.queryByRole('button', { name: /Create Account|Sign up/i }),
    ).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Email address/i), {
      target: { value: 'wrong@example.com' },
    });
    fireEvent.change(screen.getByLabelText(/Password/i), {
      target: { value: 'bad-pass' },
    });
    fireEvent.click(screen.getByRole('button', { name: /^Sign in$/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Invalid login credentials');
    });

    fireEvent.change(screen.getByLabelText(/Email address/i), {
      target: { value: USER_A.email },
    });
    fireEvent.change(screen.getByLabelText(/Password/i), {
      target: { value: 'valid-pass' },
    });
    fireEvent.click(screen.getByRole('button', { name: /^Sign in$/i }));

    await waitFor(() => {
      expect(screen.getByText(USER_A.email)).toBeInTheDocument();
      expect(
        screen.getByRole('heading', { name: /Register Public GitHub Project/i }),
      ).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Sign out/i }));
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /Sign in to SupplyGuard/i })).toBeInTheDocument();
    });
  });

  it('handles 401 and 503 failures during /api/v1/auth/me profile synchronization', async () => {
    const mock401 = createMockAuthClient(SESSION_A);
    const api401 = createMockApiClient({
      getMe: vi.fn(async () => {
        throw new ApiClientError(401, 'INVALID_TOKEN', 'Invalid authentication token.');
      }),
    });

    const { unmount } = render(
      <App
        autoCheckHealth={false}
        envResult={VALID_ENV}
        authClient={mock401.authClient}
        apiClient={api401}
      />,
    );

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /Sign in to SupplyGuard/i })).toBeInTheDocument();
    });
    unmount();

    const mock503 = createMockAuthClient(SESSION_A);
    let attempts = 0;
    const api503 = createMockApiClient({
      getMe: vi.fn(async () => {
        attempts += 1;
        if (attempts === 1) {
          throw new ApiClientError(503, 'DATABASE_UNAVAILABLE', 'Storage temporarily unavailable.');
        }
        return { user: USER_A };
      }),
    });

    render(
      <App
        autoCheckHealth={false}
        envResult={VALID_ENV}
        authClient={mock503.authClient}
        apiClient={api503}
      />,
    );

    await waitFor(() => {
      expect(
        screen.getByRole('heading', { name: /Unable to Verify Profile/i }),
      ).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /^Retry$/i }));
    await waitFor(() => {
      expect(screen.getByText(USER_A.email)).toBeInTheDocument();
    });
  });

  it('Regression 1: rejects delayed User A /auth/me response when User B signs in mid-sync', async () => {
    const { authClient, emit } = createMockAuthClient(null);
    const userADeferred = createDeferred<{ user: AppUser }>();
    const userBDeferred = createDeferred<{ user: AppUser }>();
    let callCount = 0;

    const apiClient = createMockApiClient({
      getMe: vi.fn(async (signal?: AbortSignal) => {
        callCount += 1;
        if (callCount === 1) {
          expect(signal).toBeDefined();
          return userADeferred.promise;
        }
        return userBDeferred.promise;
      }),
    });

    render(
      <App
        autoCheckHealth={false}
        envResult={VALID_ENV}
        authClient={authClient}
        apiClient={apiClient}
      />,
    );

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /Sign in to SupplyGuard/i })).toBeInTheDocument();
    });

    // User A signs in -> /auth/me stays pending
    act(() => {
      emit('SIGNED_IN', SESSION_A);
    });
    await waitFor(() => {
      expect(apiClient.getMe).toHaveBeenCalledTimes(1);
    });

    // User B signs in before User A's /auth/me resolves
    act(() => {
      emit('SIGNED_IN', SESSION_B);
    });
    await waitFor(() => {
      expect(apiClient.getMe).toHaveBeenCalledTimes(2);
    });

    // User A's delayed response resolves AFTER User B's session is active -> must be ignored
    await act(async () => {
      userADeferred.resolve({ user: USER_A });
      await Promise.resolve();
    });
    expect(screen.queryByText(USER_A.email)).not.toBeInTheDocument();

    // User B's response resolves -> only User B is authenticated
    await act(async () => {
      userBDeferred.resolve({ user: USER_B });
      await Promise.resolve();
    });
    await waitFor(() => {
      expect(screen.getByText(USER_B.email)).toBeInTheDocument();
      expect(screen.queryByText(USER_A.email)).not.toBeInTheDocument();
    });
  });

  it('Regression 2: discards stale initial getSession() result when superseded by a newer auth event', async () => {
    const deferredGetSession = createDeferred<{
      data: { session: AuthSession | null };
      error: null;
    }>();
    const { authClient, emit } = createMockAuthClient(null);
    authClient.getSession = vi.fn(() => deferredGetSession.promise);

    const apiClient = createMockApiClient({
      getMe: vi.fn(async () => ({ user: USER_B })),
    });

    render(
      <App
        autoCheckHealth={false}
        envResult={VALID_ENV}
        authClient={authClient}
        apiClient={apiClient}
      />,
    );

    // Newer auth event arrives for User B while initial getSession() is still pending
    act(() => {
      emit('SIGNED_IN', SESSION_B);
    });

    await waitFor(() => {
      expect(screen.getByText(USER_B.email)).toBeInTheDocument();
    });

    // Older getSession() resolves with User A's stale session -> must not overwrite User B
    await act(async () => {
      deferredGetSession.resolve({ data: { session: SESSION_A }, error: null });
      await Promise.resolve();
    });

    expect(screen.getByText(USER_B.email)).toBeInTheDocument();
    expect(screen.queryByText(USER_A.email)).not.toBeInTheDocument();
    expect(apiClient.getMe).toHaveBeenCalledTimes(1);
  });

  it('Regression 3: preserves pending /auth/me when same-user TOKEN_REFRESHED fires and makes exactly one /auth/me call', async () => {
    const { authClient, emit } = createMockAuthClient(null);
    const pendingMe = createDeferred<{ user: AppUser }>();
    const apiClient = createMockApiClient({
      getMe: vi.fn(() => pendingMe.promise),
    });

    render(
      <App
        autoCheckHealth={false}
        envResult={VALID_ENV}
        authClient={authClient}
        apiClient={apiClient}
      />,
    );

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /Sign in to SupplyGuard/i })).toBeInTheDocument();
    });

    act(() => {
      emit('SIGNED_IN', SESSION_A);
    });
    await waitFor(() => {
      expect(apiClient.getMe).toHaveBeenCalledTimes(1);
    });

    // Same-user TOKEN_REFRESHED arrives while /auth/me is still pending
    act(() => {
      emit('TOKEN_REFRESHED', SESSION_A_REFRESHED);
    });

    // Resolve the original pending /auth/me request -> User A authenticates with 1 total call
    await act(async () => {
      pendingMe.resolve({ user: USER_A });
      await Promise.resolve();
    });

    await waitFor(() => {
      expect(screen.getByText(USER_A.email)).toBeInTheDocument();
    });
    expect(apiClient.getMe).toHaveBeenCalledTimes(1);
  });

  it('Regression 4: transitions to Sign-In screen when onAuthStateChange emits INITIAL_SESSION with null session', async () => {
    const { authClient } = createMockAuthClient(null);
    const originalOnAuthStateChange = authClient.onAuthStateChange;
    authClient.onAuthStateChange = vi.fn((cb) => {
      const sub = originalOnAuthStateChange(cb);
      queueMicrotask(() => {
        cb('INITIAL_SESSION', null);
      });
      return sub;
    });

    const apiClient = createMockApiClient();

    render(
      <App
        autoCheckHealth={false}
        envResult={VALID_ENV}
        authClient={authClient}
        apiClient={apiClient}
      />,
    );

    expect(screen.getByText(/Initializing SupplyGuard session/i)).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /Sign in to SupplyGuard/i })).toBeInTheDocument();
    });
    expect(screen.queryByText(/Initializing SupplyGuard session/i)).not.toBeInTheDocument();
    expect(apiClient.getMe).not.toHaveBeenCalled();
  });
});
