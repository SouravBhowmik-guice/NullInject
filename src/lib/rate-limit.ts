import { LIMITS } from "./config";

interface RateLimitBucket {
  count: number;
  resetAtMs: number;
}

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetAtMs: number;
  retryAfterSec: number;
}

/**
 * Fixed-window in-memory IP rate limiter with bounded bucket cleanup.
 */
export class FixedWindowRateLimiter {
  private readonly buckets = new Map<string, RateLimitBucket>();
  private readonly maxEntries: number;

  constructor(maxEntries = 1000) {
    this.maxEntries = maxEntries;
  }

  check(
    key: string,
    limit: number,
    windowMs: number = LIMITS.RATE_LIMIT_WINDOW_MS,
    nowMs: number = Date.now()
  ): RateLimitResult {
    const existing = this.buckets.get(key);

    if (!existing || nowMs >= existing.resetAtMs) {
      if (!existing && this.buckets.size >= this.maxEntries) {
        this.pruneExpired(nowMs);
        if (this.buckets.size >= this.maxEntries) {
          const oldestKey = this.buckets.keys().next().value;
          if (oldestKey !== undefined) {
            this.buckets.delete(oldestKey);
          }
        }
      }

      const resetAtMs = nowMs + windowMs;
      this.buckets.set(key, { count: 1, resetAtMs });
      return {
        allowed: true,
        limit,
        remaining: Math.max(0, limit - 1),
        resetAtMs,
        retryAfterSec: 0,
      };
    }

    if (existing.count >= limit) {
      const retryAfterSec = Math.max(
        1,
        Math.ceil((existing.resetAtMs - nowMs) / 1000)
      );
      return {
        allowed: false,
        limit,
        remaining: 0,
        resetAtMs: existing.resetAtMs,
        retryAfterSec,
      };
    }

    existing.count += 1;
    return {
      allowed: true,
      limit,
      remaining: Math.max(0, limit - existing.count),
      resetAtMs: existing.resetAtMs,
      retryAfterSec: 0,
    };
  }

  clear(): void {
    this.buckets.clear();
  }

  private pruneExpired(nowMs: number): void {
    for (const [k, bucket] of this.buckets.entries()) {
      if (nowMs >= bucket.resetAtMs) {
        this.buckets.delete(k);
      }
    }
  }
}

const globalForRateLimit = globalThis as typeof globalThis & {
  __promptShieldRateLimiter?: FixedWindowRateLimiter;
};

export const apiRateLimiter =
  globalForRateLimit.__promptShieldRateLimiter ?? new FixedWindowRateLimiter();

if (!globalForRateLimit.__promptShieldRateLimiter) {
  globalForRateLimit.__promptShieldRateLimiter = apiRateLimiter;
}

/**
 * Extracts a normalized client identifier from incoming HTTP headers.
 */
export function getClientIp(headers: Headers): string {
  const forwarded = headers.get("x-forwarded-for");
  if (forwarded) {
    const firstIp = forwarded.split(",")[0]?.trim();
    if (firstIp) {
      return firstIp;
    }
  }
  const realIp = headers.get("x-real-ip")?.trim();
  return realIp || "127.0.0.1";
}
