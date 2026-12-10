import { useEffect, useState } from 'react';
import { fetchHealthStatus, type HealthResult } from './lib/health';

export interface AppProps {
  autoCheckHealth?: boolean;
  healthFetcher?: () => Promise<HealthResult>;
}

const DEFAULT_API_BASE = import.meta.env.VITE_API_BASE_URL ?? 'http://localhost:4000/api/v1';

export function App({ autoCheckHealth = true, healthFetcher }: AppProps) {
  const [health, setHealth] = useState<HealthResult | null>(null);

  useEffect(() => {
    if (!autoCheckHealth) {
      return;
    }

    let cancelled = false;
    const runCheck = healthFetcher ?? (() => fetchHealthStatus(DEFAULT_API_BASE));

    void runCheck().then((result) => {
      if (!cancelled) {
        setHealth(result);
      }
    });

    return () => {
      cancelled = true;
    };
  }, [autoCheckHealth, healthFetcher]);

  return (
    <main className="mx-auto flex min-h-screen max-w-3xl flex-col justify-center px-6 py-12">
      <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-8 shadow-lg">
        <p className="text-xs font-semibold tracking-wider text-emerald-400 uppercase">
          Phase 2.2 Application Skeleton
        </p>
        <h1 className="mt-2 text-3xl font-bold tracking-tight text-white">SupplyGuard</h1>
        <p className="mt-2 text-sm text-slate-300">
          Risk-Aware Software Supply Chain Assurance Platform
        </p>

        <div className="mt-6 rounded-lg border border-slate-800 bg-slate-950/80 p-4 text-sm">
          <span className="font-medium text-slate-400">Backend API Status: </span>
          {!autoCheckHealth && health === null ? (
            <span className="text-slate-400">Not checked</span>
          ) : health === null ? (
            <span className="text-amber-300">Checking...</span>
          ) : health.ok ? (
            <span className="font-semibold text-emerald-400">Connected ({health.status})</span>
          ) : (
            <span className="font-semibold text-rose-400">Offline ({health.message})</span>
          )}
        </div>
      </section>
    </main>
  );
}
