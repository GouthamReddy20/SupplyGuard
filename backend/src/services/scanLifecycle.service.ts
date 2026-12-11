import type { ScanLifecycleStatus } from '@prisma/client';
import { HttpError } from '../middleware/errorHandler.js';

export const ACTIVE_SCAN_STATUSES: readonly ScanLifecycleStatus[] = [
  'QUEUED',
  'DISPATCHED',
  'RUNNING',
  'COLLECTING_RESULTS',
  'PROCESSING',
];

export const ALLOWED_SCAN_TRANSITIONS: Readonly<
  Record<ScanLifecycleStatus, readonly ScanLifecycleStatus[]>
> = {
  QUEUED: ['DISPATCHED', 'CANCELLED', 'FAILED'],
  DISPATCHED: ['RUNNING', 'CANCELLED', 'FAILED', 'TIMED_OUT'],
  RUNNING: ['COLLECTING_RESULTS', 'CANCELLED', 'FAILED', 'TIMED_OUT'],
  COLLECTING_RESULTS: ['PROCESSING', 'CANCELLED', 'FAILED', 'TIMED_OUT'],
  PROCESSING: ['COMPLETED', 'FAILED'],
  COMPLETED: [],
  FAILED: [],
  TIMED_OUT: [],
  CANCELLED: [],
};

export function isActiveScanStatus(status: ScanLifecycleStatus): boolean {
  return ACTIVE_SCAN_STATUSES.includes(status);
}

export function isValidScanTransition(from: ScanLifecycleStatus, to: ScanLifecycleStatus): boolean {
  return ALLOWED_SCAN_TRANSITIONS[from].includes(to);
}

export function assertValidScanTransition(
  from: ScanLifecycleStatus,
  to: ScanLifecycleStatus,
): void {
  if (!isValidScanTransition(from, to)) {
    throw new HttpError(
      409,
      'INVALID_SCAN_TRANSITION',
      `Cannot transition scan from ${from} to ${to}.`,
    );
  }
}
