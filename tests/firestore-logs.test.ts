import { describe, expect, it } from "vitest";
import { toPublicThreatLog } from "@/lib/google/firestore";

describe("toPublicThreatLog", () => {
  it("omits legacy prompt previews and model explanations", () => {
    const legacyEntry = {
      requestId: "request-1",
      timestamp: "2026-12-07T10:00:00.000Z",
      verdict: "BLOCK" as const,
      category: "prompt_injection" as const,
      riskScore: 90,
      blockedBy: "gate1_heuristics" as const,
      reason: "Contains confidential user context",
      maskedPromptPreview: "Summarize my private project details",
      piiRedactedCount: 0,
      totalFirewallLatencyMs: 2.4,
      shortCircuitedAtGate1: true,
      mode: "balanced" as const,
    };

    const result = toPublicThreatLog(legacyEntry);

    expect(result).not.toHaveProperty("reason");
    expect(result).not.toHaveProperty("maskedPromptPreview");
    expect(result.requestId).toBe("request-1");
  });
});
