import type { NextFunction, Request, Response } from 'express';
import { env } from '../config/env.js';

export class HttpError extends Error {
  public readonly statusCode: number;
  public readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
  }
}

export function errorHandler(err: unknown, req: Request, res: Response, _next: NextFunction): void {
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
      requestId: req.requestId ?? null,
    },
  });
}
