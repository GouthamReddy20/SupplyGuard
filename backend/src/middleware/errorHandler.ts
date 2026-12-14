import type { NextFunction, Request, Response } from 'express';
import { env } from '../config/env.js';

export interface ValidationErrorDetail {
  readonly field: string;
  readonly issue: string;
}

export class HttpError extends Error {
  public readonly statusCode: number;
  public readonly code: string;
  public readonly details?: readonly ValidationErrorDetail[];

  constructor(
    statusCode: number,
    code: string,
    message: string,
    details?: readonly ValidationErrorDetail[],
  ) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
    this.details = details;
  }
}

function isMalformedJsonError(err: unknown): boolean {
  if (!(err instanceof SyntaxError)) {
    return false;
  }
  const bodyParserErr = err as SyntaxError & { type?: unknown };
  return bodyParserErr.type === 'entity.parse.failed';
}

function isPayloadTooLargeError(err: unknown): boolean {
  if (!err || typeof err !== 'object') {
    return false;
  }
  const bodyParserErr = err as { type?: unknown; status?: unknown; statusCode?: unknown };
  return (
    bodyParserErr.type === 'entity.too.large' ||
    bodyParserErr.status === 413 ||
    bodyParserErr.statusCode === 413
  );
}

export function errorHandler(err: unknown, req: Request, res: Response, _next: NextFunction): void {
  if (isMalformedJsonError(err)) {
    res.status(400).json({
      error: {
        code: 'INVALID_JSON',
        message: 'Malformed JSON request body.',
        requestId: req.requestId ?? null,
      },
    });
    return;
  }

  if (isPayloadTooLargeError(err)) {
    res.status(413).json({
      error: {
        code: 'PAYLOAD_TOO_LARGE',
        message: 'Request payload exceeds maximum allowed size.',
        requestId: req.requestId ?? null,
      },
    });
    return;
  }

  const statusCode = err instanceof HttpError ? err.statusCode : 500;
  const code = err instanceof HttpError ? err.code : 'INTERNAL_SERVER_ERROR';
  const message =
    err instanceof HttpError
      ? err.message
      : env.nodeEnv === 'production'
        ? 'An unexpected internal error occurred.'
        : err instanceof Error
          ? err.message
          : 'An unexpected internal error occurred.';

  res.status(statusCode).json({
    error: {
      code,
      message,
      ...(err instanceof HttpError && err.details ? { details: err.details } : {}),
      requestId: req.requestId ?? null,
    },
  });
}
