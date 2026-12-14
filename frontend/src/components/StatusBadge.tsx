export type VisualStatus =
  | 'PASS'
  | 'WARN'
  | 'BLOCK'
  | 'FAIL'
  | 'UNKNOWN'
  | 'NOT_APPLICABLE'
  | 'HIGH'
  | 'MEDIUM'
  | 'LOW'
  | 'INVALID'
  | 'CRITICAL'
  | 'CURRENT'
  | 'STALE'
  | 'UNAVAILABLE'
  | 'UNEVALUATED';

const STYLES: Record<string, string> = {
  PASS: 'border-emerald-300 bg-emerald-50 text-emerald-800',
  CURRENT: 'border-emerald-300 bg-emerald-50 text-emerald-800',
  HIGH: 'border-emerald-300 bg-emerald-50 text-emerald-800',
  WARN: 'border-amber-300 bg-amber-50 text-amber-900',
  MEDIUM: 'border-amber-300 bg-amber-50 text-amber-900',
  STALE: 'border-amber-300 bg-amber-50 text-amber-900',
  BLOCK: 'border-red-300 bg-red-50 text-red-800',
  FAIL: 'border-red-300 bg-red-50 text-red-800',
  CRITICAL: 'border-red-300 bg-red-50 text-red-800',
  INVALID: 'border-red-300 bg-red-50 text-red-800',
  LOW: 'border-slate-300 bg-slate-100 text-slate-800',
  UNKNOWN: 'border-dashed border-slate-400 bg-slate-100 text-slate-700',
  UNAVAILABLE: 'border-dashed border-slate-400 bg-slate-100 text-slate-700',
  UNEVALUATED: 'border-slate-300 bg-slate-50 text-slate-600',
  NOT_APPLICABLE: 'border-slate-200 bg-slate-50 text-slate-500',
};

const PREFIX: Record<string, string> = {
  PASS: '✓',
  WARN: '!',
  BLOCK: '✕',
  FAIL: '✕',
  CRITICAL: '✕',
  INVALID: '✕',
  UNKNOWN: '?',
  UNAVAILABLE: '?',
  NOT_APPLICABLE: '—',
};

const SEVERITY_STYLES: Record<string, string> = {
  CRITICAL: 'border-rose-300 bg-rose-50 text-rose-800',
  HIGH: 'border-orange-300 bg-orange-50 text-orange-900',
  MEDIUM: 'border-amber-300 bg-amber-50 text-amber-900',
  LOW: 'border-sky-300 bg-sky-50 text-sky-900',
  UNKNOWN: 'border-slate-300 bg-slate-100 text-slate-700',
  INFO: 'border-slate-300 bg-slate-100 text-slate-700',
  WARN: 'border-amber-300 bg-amber-50 text-amber-900',
  BLOCK: 'border-rose-300 bg-rose-50 text-rose-800',
  FAIL: 'border-rose-300 bg-rose-50 text-rose-800',
};

const SEVERITY_PREFIX: Record<string, string> = {
  CRITICAL: '✕',
  HIGH: '!',
  MEDIUM: '~',
  LOW: '-',
  UNKNOWN: '?',
  INFO: 'i',
  WARN: '!',
  BLOCK: '✕',
  FAIL: '✕',
};

export function StatusBadge({
  status,
  label,
  variant = 'default',
}: {
  readonly status: string;
  readonly label?: string;
  readonly variant?: 'default' | 'severity' | 'tier';
}) {
  const cls =
    variant === 'severity'
      ? (SEVERITY_STYLES[status] ?? STYLES[status] ?? 'border-slate-300 bg-slate-50 text-slate-700')
      : (STYLES[status] ?? 'border-slate-300 bg-slate-50 text-slate-700');
  const icon =
    variant === 'severity'
      ? (SEVERITY_PREFIX[status] ?? PREFIX[status] ?? '•')
      : (PREFIX[status] ?? '•');
  return (
    <span
      className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] font-semibold tracking-tight ${cls}`}
    >
      <span aria-hidden="true">{icon}</span>
      <span>{label ?? status.replace(/_/g, ' ')}</span>
    </span>
  );
}
