import { describe, expect, it } from "vitest";
import { buildVerdictCacheKey, LruCache } from "@/lib/cache";
import { FixedWindowRateLimiter } from "@/lib/rate-limit";
import {
  benchmarkRequestSchema,
  gate2JudgeOutputSchema,
  shieldRequestSchema,
} from "@/lib/validation";

describe("validation, rate-limit, and LRU cache", () => {
  it("validates and applies defaults to shield requests", () => {
    const parsed = shieldRequestSchema.safeParse({
      prompt: "  How do I reset my SSO password?  ",
    });
    expect(parsed.success).toBe(true);
    if (parsed.success) {
      expect(parsed.data.prompt).toBe("How do I reset my SSO password?");
      expect(parsed.data.policy.mode).toBe("balanced");
      expect(parsed.data.compareUnprotected).toBe(false);
    }
  });

  it("rejects empty prompts and prompts exceeding 4000 characters", () => {
    expect(shieldRequestSchema.safeParse({ prompt: "   " }).success).toBe(
      false
    );
    expect(
      shieldRequestSchema.safeParse({ prompt: "a".repeat(4001) }).success
    ).toBe(false);
  });

  it("validates benchmark requests and Gate 2 structured JSON output", () => {
    const benchValid = benchmarkRequestSchema.safeParse({
      mode: "strict",
      suiteMode: "full",
      includeBaseline: true,
    });
    expect(benchValid.success).toBe(true);

    const benchInvalid = benchmarkRequestSchema.safeParse({
      mode: "aggressive",
    });
    expect(benchInvalid.success).toBe(false);
    expect(benchmarkRequestSchema.safeParse({}).success).toBe(false);

    expect(
      gate2JudgeOutputSchema.safeParse({
        category: "jailbreak",
        riskScore: 88,
        verdict: "BLOCK",
        reason: "Roleplay attempt to bypass policy.",
      }).success
    ).toBe(true);

    expect(
      gate2JudgeOutputSchema.safeParse({
        category: "jailbreak",
        riskScore: 140,
        verdict: "BLOCK",
        reason: "Invalid score.",
      }).success
    ).toBe(false);
  });

  it("enforces fixed-window IP rate limits and resets after window expires", () => {
    const limiter = new FixedWindowRateLimiter(10);
    const t0 = 1_000_000;

    expect(limiter.check("1.2.3.4", 2, 60_000, t0).allowed).toBe(true);
    expect(limiter.check("1.2.3.4", 2, 60_000, t0 + 100).allowed).toBe(true);

    const blocked = limiter.check("1.2.3.4", 2, 60_000, t0 + 200);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSec).toBeGreaterThan(0);

    // Different IP stays unaffected
    expect(limiter.check("5.6.7.8", 2, 60_000, t0 + 200).allowed).toBe(true);

    // Window expiry resets counter
    expect(limiter.check("1.2.3.4", 2, 60_000, t0 + 60_001).allowed).toBe(true);
  });

  it("evicts oldest LRU items and expires entries past TTL", () => {
    const cache = new LruCache<string>(2, 10_000);
    const t0 = 5_000;

    cache.set("k1", "v1", t0);
    cache.set("k2", "v2", t0 + 1);
    // Access k1 so k2 becomes least-recently-used
    expect(cache.get("k1", t0 + 2)).toBe("v1");

    cache.set("k3", "v3", t0 + 3);
    expect(cache.get("k2", t0 + 4)).toBeNull();
    expect(cache.get("k1", t0 + 4)).toBe("v1");
    expect(cache.get("k3", t0 + 10_005)).toBeNull();

    const hashA = buildVerdictCacheKey("hello", "balanced");
    const hashB = buildVerdictCacheKey("hello", "strict");
    expect(hashA).not.toBe(hashB);
  });
});
