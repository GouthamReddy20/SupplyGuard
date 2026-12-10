import { createContext, useContext } from 'react';
import type { ApiClient } from '../lib/api';
import type { AppUser } from '../types/api';

export type AuthStatus =
  'initializing' | 'unconfigured' | 'unauthenticated' | 'authenticated' | 'backend_error';

export interface AuthContextValue {
  readonly authStatus: AuthStatus;
  readonly user: AppUser | null;
  readonly apiClient: ApiClient | null;
  readonly configErrors: readonly string[];
  readonly authNotice: string | null;
  readonly backendError: string | null;
  signIn(email: string, password: string): Promise<{ ok: true } | { ok: false; error: string }>;
  signOut(): Promise<void>;
  retryProfileSync(): void;
  clearAuthNotice(): void;
}

export const AuthContext = createContext<AuthContextValue | null>(null);

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within an AuthProvider.');
  }
  return ctx;
}
