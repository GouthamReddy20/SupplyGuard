import { z } from 'zod';
import { HttpError } from '../middleware/errorHandler.js';
import { validateGitBranchName } from './project.schema.js';

const IDEMPOTENCY_KEY_REGEX = /^[A-Za-z0-9._-]{1,128}$/;

export const createScanBodySchema = z.strictObject({
  ref: z
    .string()
    .superRefine((val, ctx) => {
      const issue = validateGitBranchName(val);
      if (issue) {
        ctx.addIssue({
          code: 'custom',
          message: issue,
        });
      }
    })
    .optional(),
});

export const listScansQuerySchema = z.strictObject({
  page: z.coerce.number().int().min(1).max(10000).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  status: z
    .enum([
      'QUEUED',
      'DISPATCHED',
      'RUNNING',
      'COLLECTING_RESULTS',
      'PROCESSING',
      'COMPLETED',
      'FAILED',
      'TIMED_OUT',
      'CANCELLED',
    ])
    .optional(),
});

export const scanIdParamsSchema = z.strictObject({
  id: z.string().uuid('Scan id must be a valid UUID.'),
});

export function parseIdempotencyKeyHeader(rawHeader: string | undefined): string | null {
  if (rawHeader === undefined) {
    return null;
  }
  const trimmed = rawHeader.trim();
  if (!IDEMPOTENCY_KEY_REGEX.test(trimmed)) {
    throw new HttpError(400, 'VALIDATION_ERROR', 'Request validation failed.', [
      {
        field: 'Idempotency-Key',
        issue: 'Idempotency-Key must be 1 to 128 characters matching [A-Za-z0-9._-]+.',
      },
    ]);
  }
  return trimmed;
}
