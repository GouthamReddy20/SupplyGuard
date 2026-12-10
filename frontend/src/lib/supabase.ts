import { createClient } from '@supabase/supabase-js';

export interface AuthSessionUser {
  readonly id: string;
  readonly email?: string;
}

export interface AuthSession {
  readonly access_token: string;
  readonly user: AuthSessionUser;
}

export type AuthChangeEvent =
  'INITIAL_SESSION' | 'SIGNED_IN' | 'TOKEN_REFRESHED' | 'SIGNED_OUT' | 'USER_UPDATED' | string;

export interface AuthClient {
  getSession(): Promise<{
    data: { session: AuthSession | null };
    error: { message: string } | null;
  }>;
  refreshSession(): Promise<{
    data: { session: AuthSession | null };
    error: { message: string } | null;
  }>;
  signInWithPassword(credentials: { email: string; password: string }): Promise<{
    data: { session: AuthSession | null };
    error: { message: string } | null;
  }>;
  signOut(): Promise<{ error: { message: string } | null }>;
  onAuthStateChange(callback: (event: AuthChangeEvent, session: AuthSession | null) => void): {
    unsubscribe: () => void;
  };
}

export function createSupabaseAuthClient(supabaseUrl: string, supabaseAnonKey: string): AuthClient {
  const client = createClient(supabaseUrl, supabaseAnonKey, {
    auth: {
      persistSession: true,
      autoRefreshToken: true,
      detectSessionInUrl: true,
    },
  });

  return {
    getSession: () => client.auth.getSession(),
    refreshSession: () => client.auth.refreshSession(),
    signInWithPassword: (credentials) => client.auth.signInWithPassword(credentials),
    signOut: () => client.auth.signOut(),
    onAuthStateChange: (callback) => {
      const { data } = client.auth.onAuthStateChange((event, session) => {
        callback(event, session);
      });
      return {
        unsubscribe: () => data.subscription.unsubscribe(),
      };
    },
  };
}
