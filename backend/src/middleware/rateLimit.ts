import type { NextFunction, Request, RequestHandler, Response } from 'express';

export const RATE_LIMIT_WINDOW_MS = 60_000;
export const UNAUTHENTICATED_IP_LIMIT = 60;
export const AUTHENTICATED_GENERAL_LIMIT = 120;
export const AUTHENTICATED_EXPENSIVE_LIMIT = 20;
export const MAX_RATE_LIMIT_BUCKETS = 10_000;
const MAX_KEY_LENGTH = 128;
const EXPIRED_SWEEP_BATCH = 64;

interface BucketEntry {
  count: number;
  resetAt: number;
}

export interface RateLimitDecision {
  readonly allowed: boolean;
  readonly remaining: number;
  readonly retryAfterSeconds: number;
}

export class BoundedRateLimitStore {
  private readonly buckets = new Map<string, BucketEntry>();
  private readonly windowMs: number;
  private readonly maxRequests: number;
  private readonly maxBuckets: number;
  private readonly nowFn: () => number;

  constructor(options: {
    readonly windowMs?: number;
    readonly maxRequests: number;
    readonly maxBuckets?: number;
    readonly nowFn?: () => number;
  }) {
    this.windowMs = options.windowMs ?? RATE_LIMIT_WINDOW_MS;
    this.maxRequests = options.maxRequests;
    this.maxBuckets = options.maxBuckets ?? MAX_RATE_LIMIT_BUCKETS;
    this.nowFn = options.nowFn ?? (() => Date.now());
  }

  get size(): number {
    return this.buckets.size;
  }

  /**
   * Synchronously checks and increments the request counter for `rawKey`.
   * Single-threaded synchronous execution prevents concurrent-request bypasses.
   */
  consume(rawKey: string): RateLimitDecision {
    return this.evaluate(rawKey, true);
  }

  /**
   * Synchronously checks whether `rawKey` is already over the limit without incrementing.
   */
  peek(rawKey: string): RateLimitDecision {
    return this.evaluate(rawKey, false);
  }

  private evaluate(rawKey: string, increment: boolean): RateLimitDecision {
    const key = rawKey.slice(0, MAX_KEY_LENGTH);
    const now = this.nowFn();
    const existing = this.buckets.get(key);

    if (existing && existing.resetAt > now) {
      if (existing.count >= this.maxRequests) {
        return {
          allowed: false,
          remaining: 0,
          retryAfterSeconds: Math.max(1, Math.ceil((existing.resetAt - now) / 1000)),
        };
      }
      if (increment) {
        existing.count += 1;
      }
      return {
        allowed: true,
        remaining: Math.max(0, this.maxRequests - existing.count),
        retryAfterSeconds: Math.max(1, Math.ceil((existing.resetAt - now) / 1000)),
      };
    }

    if (!increment) {
      return {
        allowed: true,
        remaining: this.maxRequests,
        retryAfterSeconds: Math.ceil(this.windowMs / 1000),
      };
    }

    if (existing) {
      this.buckets.delete(key);
    }

    if (this.buckets.size >= this.maxBuckets) {
      this.sweepExpired(now);
    }

    if (this.buckets.size >= this.maxBuckets) {
      // Fail closed for new keys when all maxBuckets slots are occupied by active
      // windows so flooding cannot evict/reset active quotas or bypass rate limits.
      return {
        allowed: false,
        remaining: 0,
        retryAfterSeconds: this.computeSaturationRetryAfterSeconds(now),
      };
    }

    const entry: BucketEntry = { count: 1, resetAt: now + this.windowMs };
    this.buckets.set(key, entry);

    return {
      allowed: true,
      remaining: Math.max(0, this.maxRequests - 1),
      retryAfterSeconds: Math.ceil(this.windowMs / 1000),
    };
  }

  private sweepExpired(now: number): void {
    let checked = 0;
    for (const [k, v] of this.buckets) {
      if (v.resetAt <= now) {
        this.buckets.delete(k);
      }
      checked += 1;
      if (checked >= EXPIRED_SWEEP_BATCH && this.buckets.size < this.maxBuckets) {
        return;
      }
    }
  }

  private computeSaturationRetryAfterSeconds(now: number): number {
    let earliestReset = now + this.windowMs;
    for (const v of this.buckets.values()) {
      if (v.resetAt < earliestReset) {
        earliestReset = v.resetAt;
      }
    }
    return Math.max(1, Math.ceil((earliestReset - now) / 1000));
  }
}

function resolveClientIp(req: Request): string {
  // Rely on req.ip / socket.remoteAddress with Express trust proxy disabled by default;
  // never trust arbitrary X-Forwarded-For headers.
  const raw = req.ip || req.socket?.remoteAddress || 'unknown';
  return raw.slice(0, 64);
}

function sendRateLimited(res: Response, req: Request, retryAfterSeconds: number): void {
  res.setHeader('Retry-After', String(retryAfterSeconds));
  res.status(429).json({
    error: {
      code: 'RATE_LIMITED',
      message: 'Too many requests. Please try again later.',
      requestId: req.requestId,
    },
  });
}

export interface AppRateLimiters {
  readonly preAuthGuard: RequestHandler;
  readonly wrapAuthMiddleware: (authMiddleware: RequestHandler) => RequestHandler;
  readonly unauthenticatedStore: BoundedRateLimitStore;
  readonly generalUserStore: BoundedRateLimitStore;
  readonly expensiveUserStore: BoundedRateLimitStore;
}

const EXPENSIVE_PATH_PATTERNS: ReadonlyArray<{ method: string; pattern: RegExp }> = [
  { method: 'POST', pattern: /^\/projects$/ },
  { method: 'POST', pattern: /^\/projects\/[^/]+\/scans$/ },
  { method: 'POST', pattern: /^\/scans\/[^/]+\/dispatch$/ },
  { method: 'POST', pattern: /^\/scans\/[^/]+\/reconcile$/ },
  { method: 'POST', pattern: /^\/scans\/[^/]+\/sboms\/ingest-generated$/ },
  { method: 'POST', pattern: /^\/scans\/[^/]+\/sboms\/import$/ },
  { method: 'POST', pattern: /^\/scans\/[^/]+\/quality\/analyze$/ },
  { method: 'POST', pattern: /^\/scans\/[^/]+\/analyze-vulnerabilities$/ },
  { method: 'POST', pattern: /^\/scans\/[^/]+\/analyze-licenses$/ },
  { method: 'POST', pattern: /^\/scans\/[^/]+\/analyze-metadata$/ },
  { method: 'POST', pattern: /^\/scans\/[^/]+\/assurance\/evaluate$/ },
  { method: 'GET', pattern: /^\/scans\/[^/]+\/assurance\/latest$/ },
  { method: 'GET', pattern: /^\/scans\/[^/]+\/assurance\/[^/]+\/report$/ },
  { method: 'GET', pattern: /^\/assurance\/compare$/ },
  { method: 'GET', pattern: /^\/sboms\/compare$/ },
  { method: 'GET', pattern: /^\/dashboard\/overview$/ },
];

export function isExpensiveApiRoute(method: string, apiSubPath: string): boolean {
  const upper = method.toUpperCase();
  return EXPENSIVE_PATH_PATTERNS.some((p) => p.method === upper && p.pattern.test(apiSubPath));
}

export function createAppRateLimiters(
  options: {
    readonly nowFn?: () => number;
    readonly maxBuckets?: number;
  } = {},
): AppRateLimiters {
  const unauthenticatedStore = new BoundedRateLimitStore({
    maxRequests: UNAUTHENTICATED_IP_LIMIT,
    maxBuckets: options.maxBuckets,
    nowFn: options.nowFn,
  });
  const generalUserStore = new BoundedRateLimitStore({
    maxRequests: AUTHENTICATED_GENERAL_LIMIT,
    maxBuckets: options.maxBuckets,
    nowFn: options.nowFn,
  });
  const expensiveUserStore = new BoundedRateLimitStore({
    maxRequests: AUTHENTICATED_EXPENSIVE_LIMIT,
    maxBuckets: options.maxBuckets,
    nowFn: options.nowFn,
  });

  const preAuthGuard: RequestHandler = (req: Request, res: Response, next: NextFunction) => {
    if (req.path === '/health') {
      next();
      return;
    }

    const ipKey = `ip:${resolveClientIp(req)}`;
    const authHeader = req.headers.authorization;
    const hasBearerToken =
      typeof authHeader === 'string' && /^Bearer\s+\S+$/i.test(authHeader.trim());

    if (!hasBearerToken) {
      const decision = unauthenticatedStore.consume(ipKey);
      if (!decision.allowed) {
        sendRateLimited(res, req, decision.retryAfterSeconds);
        return;
      }
      next();
      return;
    }

    // Even when a Bearer token is supplied, fail fast if this IP is already blocked from 401 abuse
    const peeked = unauthenticatedStore.peek(ipKey);
    if (!peeked.allowed) {
      sendRateLimited(res, req, peeked.retryAfterSeconds);
      return;
    }

    res.on('finish', () => {
      if (res.statusCode === 401) {
        unauthenticatedStore.consume(ipKey);
      }
    });
    next();
  };

  function wrapAuthMiddleware(authMiddleware: RequestHandler): RequestHandler {
    return (req: Request, res: Response, next: NextFunction) => {
      authMiddleware(req, res, (err?: unknown) => {
        if (err) {
          next(err);
          return;
        }
        const userId = req.user?.id;
        if (!userId) {
          next();
          return;
        }

        const userKey = `user:${userId}`;
        const generalDecision = generalUserStore.consume(userKey);
        if (!generalDecision.allowed) {
          sendRateLimited(res, req, generalDecision.retryAfterSeconds);
          return;
        }

        // Compute path relative to /api/v1
        const originalPath = req.originalUrl.split('?')[0] ?? req.path;
        const apiSubPath = originalPath.startsWith('/api/v1')
          ? originalPath.slice('/api/v1'.length) || '/'
          : req.path;

        if (isExpensiveApiRoute(req.method, apiSubPath)) {
          const expensiveDecision = expensiveUserStore.consume(userKey);
          if (!expensiveDecision.allowed) {
            sendRateLimited(res, req, expensiveDecision.retryAfterSeconds);
            return;
          }
        }

        next();
      });
    };
  }

  return {
    preAuthGuard,
    wrapAuthMiddleware,
    unauthenticatedStore,
    generalUserStore,
    expensiveUserStore,
  };
}
