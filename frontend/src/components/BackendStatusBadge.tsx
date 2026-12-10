import { useEffect, useState } from 'react';
import { fetchHealthStatus, type HealthResult } from '../lib/health';

export interface BackendStatusBadgeProps {
  readonly apiBaseUrl: string;
  readonly autoCheckHealth?: boolean;
  readonly healthFetcher?: () => Promise<HealthResult>;
}

export function BackendStatusBadge({
  apiBaseUrl,
  autoCheckHealth = true,
  healthFetcher,
}: BackendStatusBadgeProps) {
  const [health, setHealth] = useState<HealthResult | null>(null);

  useEffect(() => {
    if (!autoCheckHealth) {
      return;
    }

    let cancelled = false;
    const runCheck = healthFetcher ?? (() => fetchHealthStatus(apiBaseUrl));

    void runCheck().then((result) => {
      if (!cancelled) {
        setHealth(result);
      }
    });

    return () => {
      cancelled = true;
    };
  }, [apiBaseUrl, autoCheckHealth, healthFetcher]);

  return (
    <div className="inline-flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/80 px-3 py-1.5 text-xs">
      <span className="font-medium text-slate-400">Backend API Status:</span>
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
  );
}
