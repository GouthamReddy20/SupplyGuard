import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { createRemoteJWKSet, errors as joseErrors, jwtVerify } from 'jose';
import { env } from '../config/env.js';
import {
  resolveOrProvisionUser,
  type AppUserRole,
  type UserProfileResolver,
} from '../services/userProfile.service.js';
import { HttpError } from './errorHandler.js';

export interface AuthenticatedUser {
  readonly id: string;
  readonly supabaseAuthId: string;
  readonly email: string;
  readonly displayName: string | null;
  readonly role: AppUserRole;
}

declare module 'express-serve-static-core' {
  interface Request {
    user?: AuthenticatedUser;
  }
}

export interface RequireAuthOptions {
  readonly jwksUrl?: string;
  readonly jwtIssuer?: string;
  readonly jwksCooldownMs?: number;
  readonly resolveUser?: UserProfileResolver;
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ALLOWED_JWT_ALGORITHMS = ['ES256', 'RS256'];

function extractBearerToken(headerValue: string | undefined): string {
  if (headerValue === undefined || headerValue.trim() === '') {
    throw new HttpError(401, 'MISSING_TOKEN', 'Authorization Bearer token is required.');
  }
  const parts = headerValue.trim().split(/\s+/);
  if (parts.length !== 2 || parts[0] !== 'Bearer' || !parts[1]) {
    throw new HttpError(401, 'INVALID_AUTH_HEADER', 'Authorization header must be a Bearer token.');
  }
  return parts[1];
}

function isTokenValidationError(err: unknown): boolean {
  return (
    err instanceof joseErrors.JWTExpired ||
    err instanceof joseErrors.JWSSignatureVerificationFailed ||
    err instanceof joseErrors.JOSEAlgNotAllowed ||
    err instanceof joseErrors.JWTClaimValidationFailed ||
    err instanceof joseErrors.JWKSNoMatchingKey ||
    err instanceof joseErrors.JWKSMultipleMatchingKeys ||
    err instanceof joseErrors.JWTInvalid ||
    err instanceof joseErrors.JWSInvalid ||
    err instanceof joseErrors.JWKSInvalid
  );
}

export function getAuthenticatedUser(req: Request): AuthenticatedUser {
  if (!req.user) {
    throw new HttpError(401, 'UNAUTHORIZED', 'Authentication is required.');
  }
  return req.user;
}

export function createRequireAuth(options: RequireAuthOptions = {}): RequestHandler {
  const jwksUrl = options.jwksUrl ?? env.supabaseJwksUrl;
  const jwtIssuer = options.jwtIssuer ?? env.supabaseJwtIssuer;
  const resolveUser = options.resolveUser ?? resolveOrProvisionUser;
  const cooldownDuration = options.jwksCooldownMs ?? 30_000;

  const jwks = jwksUrl ? createRemoteJWKSet(new URL(jwksUrl), { cooldownDuration }) : null;

  return async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
    try {
      if (!jwks || !jwtIssuer) {
        throw new HttpError(
          503,
          'AUTH_NOT_CONFIGURED',
          'Authentication provider is not configured.',
        );
      }

      const token = extractBearerToken(req.header('authorization'));

      let payload;
      try {
        const verified = await jwtVerify(token, jwks, {
          issuer: jwtIssuer,
          audience: 'authenticated',
          algorithms: ALLOWED_JWT_ALGORITHMS,
          requiredClaims: ['exp', 'sub'],
        });
        payload = verified.payload;
      } catch (err) {
        if (err instanceof joseErrors.JWTExpired) {
          throw new HttpError(401, 'TOKEN_EXPIRED', 'Authentication token has expired.');
        }
        if (isTokenValidationError(err)) {
          throw new HttpError(401, 'INVALID_TOKEN', 'Invalid authentication token.');
        }
        throw new HttpError(
          503,
          'AUTH_PROVIDER_UNAVAILABLE',
          'Authentication verification service is temporarily unavailable.',
        );
      }

      if (typeof payload.sub !== 'string' || !UUID_REGEX.test(payload.sub)) {
        throw new HttpError(401, 'INVALID_SUBJECT', 'Token subject must be a valid UUID.');
      }

      const rawEmail = payload.email;
      if (typeof rawEmail !== 'string' || !rawEmail.trim().includes('@')) {
        throw new HttpError(401, 'EMAIL_CLAIM_REQUIRED', 'Signed email claim is required.');
      }

      const user = await resolveUser({
        supabaseAuthId: payload.sub,
        email: rawEmail.trim().toLowerCase(),
      });

      req.user = user;
      next();
    } catch (err) {
      next(err);
    }
  };
}

export const requireAuth: RequestHandler = createRequireAuth();
