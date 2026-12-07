import { createHash } from "node:crypto";
import { LIMITS } from "./config";
import type { Gate2Result, PolicyMode } from "./firewall/types";

interface CacheEntry<T> {
  value: T;
  expiresAtMs: number;
}

/**
 * Bounded LRU cache with per-entry TTL for semantic judge verdicts.
 */
export class LruCache<T> {
  private readonly store = new Map<string, CacheEntry<T>>();
  private readonly maxEntries: number;
  private readonly ttlMs: number;

  constructor(
    maxEntries: number = LIMITS.LRU_CACHE_MAX_ENTRIES,
    ttlMs: number = LIMITS.LRU_CACHE_TTL_MS
  ) {
    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
  }

  get(key: string, nowMs: number = Date.now()): T | null {
    const entry = this.store.get(key);
    if (!entry) {
      return null;
    }
    if (nowMs >= entry.expiresAtMs) {
      this.store.delete(key);
      return null;
    }
    // Refresh recency in insertion-ordered Map
    this.store.delete(key);
    this.store.set(key, entry);
    return entry.value;
  }

  set(key: string, value: T, nowMs: number = Date.now()): void {
    if (this.store.has(key)) {
      this.store.delete(key);
    } else if (this.store.size >= this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
      }
    }
    this.store.set(key, {
      value,
      expiresAtMs: nowMs + this.ttlMs,
    });
  }

  clear(): void {
    this.store.clear();
  }

  get size(): number {
    return this.store.size;
  }
}

export function buildVerdictCacheKey(
  normalizedPrompt: string,
  policyMode: PolicyMode
): string {
  return createHash("sha256")
    .update(`${policyMode}:${normalizedPrompt}`)
    .digest("hex");
}

const globalForCache = globalThis as typeof globalThis & {
  __promptShieldVerdictCache?: LruCache<Gate2Result>;
};

export const verdictCache =
  globalForCache.__promptShieldVerdictCache ?? new LruCache<Gate2Result>();

if (!globalForCache.__promptShieldVerdictCache) {
  globalForCache.__promptShieldVerdictCache = verdictCache;
}
