import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { frontendEnv, type FrontendEnvResult } from '../config/env';
import { ApiClientError, createApiClient, type ApiClient } from '../lib/api';
import { createSupabaseAuthClient, type AuthClient, type AuthSession } from '../lib/supabase';
import type { AppUser } from '../types/api';
import { AuthContext, type AuthContextValue, type AuthStatus } from './AuthContext';

export interface AuthProviderProps {
  readonly children: ReactNode;
  readonly envResult?: FrontendEnvResult;
  readonly authClient?: AuthClient;
  readonly apiClient?: ApiClient;
}

export function AuthProvider({
  children,
  envResult = frontendEnv,
  authClient: injectedAuthClient,
  apiClient: injectedApiClient,
}: AuthProviderProps) {
  const isConfigured = Boolean(injectedAuthClient || envResult.ok);

  const authClient = useMemo<AuthClient | null>(() => {
    if (injectedAuthClient) {
      return injectedAuthClient;
    }
    if (!envResult.ok) {
      return null;
    }
    return createSupabaseAuthClient(envResult.config.supabaseUrl, envResult.config.supabaseAnonKey);
  }, [injectedAuthClient, envResult]);

  const [authStatus, setAuthStatus] = useState<AuthStatus>(
    isConfigured ? 'initializing' : 'unconfigured',
  );
  const [activeSession, setActiveSession] = useState<AuthSession | null>(null);
  const [user, setUser] = useState<AppUser | null>(null);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [backendError, setBackendError] = useState<string | null>(null);
  const [syncRetryCounter, setSyncRetryCounter] = useState(0);

  const mountedRef = useRef(true);
  const authEventGenerationRef = useRef(0);
  const sessionIdentityGenerationRef = useRef(0);
  const observedSessionUserIdRef = useRef<string | null>(null);
  const syncedUserIdRef = useRef<string | null>(null);
  const syncAbortControllerRef = useRef<AbortController | null>(null);

  const clearSessionState = useCallback((notice: string | null) => {
    sessionIdentityGenerationRef.current += 1;
    observedSessionUserIdRef.current = null;
    syncedUserIdRef.current = null;
    syncAbortControllerRef.current?.abort();
    syncAbortControllerRef.current = null;

    if (!mountedRef.current) {
      return;
    }

    setActiveSession(null);
    setUser(null);
    setBackendError(null);
    if (notice !== null) {
      setAuthNotice(notice);
    }
    setAuthStatus('unauthenticated');
  }, []);

  const handleAuthFailure = useCallback(
    (error: ApiClientError) => {
      const notice =
        error.code === 'TOKEN_EXPIRED'
          ? 'Your session has expired. Please sign in again.'
          : 'Your session is invalid or has expired. Please sign in again.';

      clearSessionState(notice);
      if (authClient) {
        void authClient.signOut().catch(() => {
          // Best-effort local sign-out cleanup
        });
      }
    },
    [authClient, clearSessionState],
  );

  const apiClient = useMemo<ApiClient | null>(() => {
    if (injectedApiClient) {
      return injectedApiClient;
    }
    if (!authClient) {
      return null;
    }
    const baseUrl = envResult.ok ? envResult.config.apiBaseUrl : envResult.apiBaseUrl;
    return createApiClient({
      baseUrl,
      getAccessToken: async () => {
        const { data } = await authClient.getSession();
        return data.session?.access_token ?? null;
      },
      refreshAccessToken: async () => {
        const { data, error } = await authClient.refreshSession();
        if (error || !data.session) {
          return null;
        }
        return data.session.access_token;
      },
    });
  }, [injectedApiClient, authClient, envResult]);

  useEffect(() => {
    if (!injectedApiClient && apiClient?.setOnAuthFailure) {
      apiClient.setOnAuthFailure(handleAuthFailure);
      return () => {
        apiClient.setOnAuthFailure?.(undefined);
      };
    }
    return undefined;
  }, [injectedApiClient, apiClient, handleAuthFailure]);

  // 1. Subscribe to onAuthStateChange BEFORE calling getSession().
  // Never await backend API or Supabase SDK operations inside onAuthStateChange.
  useEffect(() => {
    mountedRef.current = true;

    if (!authClient) {
      return () => {
        mountedRef.current = false;
      };
    }

    const initGen = authEventGenerationRef.current;

    const subscription = authClient.onAuthStateChange((_event, session) => {
      if (!mountedRef.current) {
        return;
      }

      authEventGenerationRef.current += 1;

      const prevObservedUserId = observedSessionUserIdRef.current;
      const nextObservedUserId = session?.user.id ?? null;

      if (nextObservedUserId !== prevObservedUserId) {
        observedSessionUserIdRef.current = nextObservedUserId;
        sessionIdentityGenerationRef.current += 1;
        syncAbortControllerRef.current?.abort();
        syncAbortControllerRef.current = null;
        syncedUserIdRef.current = null;
        setUser(null);
        setBackendError(null);

        if (nextObservedUserId === null) {
          setActiveSession(null);
          setAuthStatus('unauthenticated');
        } else {
          setAuthNotice(null);
          setAuthStatus('initializing');
          setActiveSession(session);
        }
      } else if (session !== null) {
        // Same-user event (e.g., TOKEN_REFRESHED): keep identity generation and in-flight sync intact
        setActiveSession(session);
      } else {
        // Null session event when no user was previously observed (e.g., INITIAL_SESSION with no session)
        setActiveSession(null);
        setUser(null);
        setAuthStatus('unauthenticated');
      }
    });

    void authClient.getSession().then(
      ({ data, error }) => {
        if (!mountedRef.current || authEventGenerationRef.current !== initGen) {
          return;
        }

        const session = error ? null : data.session;
        const nextUserId = session?.user.id ?? null;

        if (observedSessionUserIdRef.current !== nextUserId) {
          observedSessionUserIdRef.current = nextUserId;
          sessionIdentityGenerationRef.current += 1;
        }

        if (session === null) {
          setActiveSession(null);
          setUser(null);
          setAuthStatus('unauthenticated');
        } else {
          setActiveSession(session);
        }
      },
      () => {
        if (!mountedRef.current || authEventGenerationRef.current !== initGen) {
          return;
        }
        clearSessionState(null);
      },
    );

    return () => {
      mountedRef.current = false;
      subscription.unsubscribe();
      syncAbortControllerRef.current?.abort();
      syncAbortControllerRef.current = null;
    };
  }, [authClient, clearSessionState]);

  // 2. Synchronize backend /api/v1/auth/me outside onAuthStateChange, keyed on user identity.
  const activeSessionUserId = activeSession?.user.id ?? null;

  useEffect(() => {
    if (!activeSessionUserId || !apiClient) {
      return;
    }

    if (syncedUserIdRef.current === activeSessionUserId) {
      return;
    }

    syncAbortControllerRef.current?.abort();
    const controller = new AbortController();
    syncAbortControllerRef.current = controller;

    const syncIdentityGen = sessionIdentityGenerationRef.current;
    const targetUserId = activeSessionUserId;

    void apiClient.getMe(controller.signal).then(
      (response) => {
        if (
          !mountedRef.current ||
          controller.signal.aborted ||
          sessionIdentityGenerationRef.current !== syncIdentityGen ||
          observedSessionUserIdRef.current !== targetUserId
        ) {
          return;
        }

        syncedUserIdRef.current = targetUserId;
        setUser(response.user);
        setBackendError(null);
        setAuthStatus('authenticated');
      },
      (err: unknown) => {
        if (
          !mountedRef.current ||
          controller.signal.aborted ||
          sessionIdentityGenerationRef.current !== syncIdentityGen ||
          observedSessionUserIdRef.current !== targetUserId
        ) {
          return;
        }

        if (err instanceof ApiClientError && err.status === 401) {
          handleAuthFailure(err);
          return;
        }

        const message =
          err instanceof ApiClientError
            ? err.message
            : 'Unable to verify your SupplyGuard profile with the backend.';
        setBackendError(message);
        setAuthStatus('backend_error');
      },
    );

    return () => {
      controller.abort();
    };
  }, [activeSessionUserId, apiClient, syncRetryCounter, handleAuthFailure]);

  const signIn = useCallback(
    async (
      email: string,
      password: string,
    ): Promise<{ ok: true } | { ok: false; error: string }> => {
      if (!authClient) {
        return { ok: false, error: 'Authentication is not configured.' };
      }

      setAuthNotice(null);
      const { error } = await authClient.signInWithPassword({ email, password });
      if (error) {
        return { ok: false, error: error.message || 'Invalid email or password.' };
      }
      return { ok: true };
    },
    [authClient],
  );

  const signOut = useCallback(async () => {
    clearSessionState(null);
    setAuthNotice(null);
    if (authClient) {
      await authClient.signOut().catch(() => {
        // Ignore sign-out transport errors after local state has been cleared
      });
    }
  }, [authClient, clearSessionState]);

  const retryProfileSync = useCallback(() => {
    if (!activeSessionUserId) {
      return;
    }
    syncedUserIdRef.current = null;
    setBackendError(null);
    setAuthStatus('initializing');
    setSyncRetryCounter((n) => n + 1);
  }, [activeSessionUserId]);

  const clearAuthNotice = useCallback(() => {
    setAuthNotice(null);
  }, []);

  const effectiveAuthStatus: AuthStatus = !authClient ? 'unconfigured' : authStatus;

  const value = useMemo<AuthContextValue>(
    () => ({
      authStatus: effectiveAuthStatus,
      user,
      apiClient,
      configErrors: envResult.ok ? [] : envResult.errors,
      authNotice,
      backendError,
      signIn,
      signOut,
      retryProfileSync,
      clearAuthNotice,
    }),
    [
      effectiveAuthStatus,
      user,
      apiClient,
      envResult,
      authNotice,
      backendError,
      signIn,
      signOut,
      retryProfileSync,
      clearAuthNotice,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
