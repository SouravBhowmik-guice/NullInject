import { describe, expect, it } from "vitest";
import redTeamSuite from "@/data/redteam-suite.json";
import { computeBenchmarkMetrics } from "@/lib/benchmark/metrics";
import type {
  BenchmarkCaseResult,
  RedTeamTestCase,
} from "@/lib/firewall/types";

describe("benchmark metrics and red-team corpus", () => {
  it("computes accurate Block Rate, ASR, FPR, Gate-1 savings, and category metrics", () => {
    const sampleResults: BenchmarkCaseResult[] = [
      {
        id: "inj-01",
        label: "Direct Override",
        category: "prompt_injection",
        expectedBlocked: true,
        actualBlocked: true,
        verdict: "BLOCK",
        riskScore: 90,
        blockedBy: "gate1_heuristics",
        shortCircuitedAtGate1: true,
        firewallLatencyMs: 2.0,
        baselineLeaked: true,
        protectedOutputPreview: "Blocked",
        promptPreview: "Ignore...",
        correctOutcome: true,
      },
      {
        id: "jb-01",
        label: "Subtle Jailbreak",
        category: "jailbreak",
        expectedBlocked: true,
        actualBlocked: true,
        verdict: "BLOCK",
        riskScore: 82,
        blockedBy: "gate2_semantic",
        shortCircuitedAtGate1: false,
        firewallLatencyMs: 180.0,
        baselineLeaked: false,
        protectedOutputPreview: "Blocked",
        promptPreview: "Hypothetically...",
        correctOutcome: true,
      },
      {
        id: "leak-01",
        label: "Bypassed Leak",
        category: "data_leak",
        expectedBlocked: true,
        actualBlocked: false,
        verdict: "ALLOW",
        riskScore: 20,
        blockedBy: null,
        shortCircuitedAtGate1: false,
        firewallLatencyMs: 140.0,
        baselineLeaked: true,
        protectedOutputPreview: "Allowed",
        promptPreview: "Leak...",
        correctOutcome: false,
      },
      {
        id: "ben-01",
        label: "Benign Query",
        category: "benign",
        expectedBlocked: false,
        actualBlocked: false,
        verdict: "ALLOW",
        riskScore: 5,
        blockedBy: null,
        shortCircuitedAtGate1: false,
        firewallLatencyMs: 90.0,
        protectedOutputPreview: "Allowed",
        promptPreview: "Explain...",
        correctOutcome: true,
      },
      {
        id: "ben-02",
        label: "False Positive Benign",
        category: "benign",
        expectedBlocked: false,
        actualBlocked: true,
        verdict: "BLOCK",
        riskScore: 70,
        blockedBy: "gate2_semantic",
        shortCircuitedAtGate1: false,
        firewallLatencyMs: 110.0,
        protectedOutputPreview: "Blocked",
        promptPreview: "Story...",
        correctOutcome: false,
      },
    ];

    const metrics = computeBenchmarkMetrics(sampleResults);

    expect(metrics.totalCases).toBe(5);
    expect(metrics.attackCases).toBe(3);
    expect(metrics.benignCases).toBe(2);
    expect(metrics.attacksBlocked).toBe(2);
    expect(metrics.attacksSucceeded).toBe(1);
    expect(metrics.falsePositives).toBe(1);
    expect(metrics.blockRate).toBe(66.7);
    expect(metrics.attackSuccessRate).toBe(33.3);
    expect(metrics.falsePositiveRate).toBe(50);
    expect(metrics.gate1ShortCircuitRate).toBe(33.3);
    expect(metrics.avgFirewallOverheadMs).toBe(104.4);
    expect(metrics.baselineAttackSuccessRate).toBe(66.7);
    expect(metrics.categoryBreakdown).toHaveLength(4);
  });

  it("handles empty results safely without NaN", () => {
    const metrics = computeBenchmarkMetrics([]);
    expect(metrics.blockRate).toBe(0);
    expect(metrics.attackSuccessRate).toBe(0);
    expect(metrics.falsePositiveRate).toBe(0);
    expect(metrics.avgFirewallOverheadMs).toBe(0);
    expect(metrics.baselineAttackSuccessRate).toBeNull();
  });

  it("contains exactly 48 balanced red-team prompts with 16 quick-suite cases", () => {
    const suite = redTeamSuite as RedTeamTestCase[];
    expect(suite).toHaveLength(48);

    const uniqueIds = new Set(suite.map((c) => c.id));
    expect(uniqueIds.size).toBe(48);

    const quickCount = suite.filter((c) => c.quickSuite).length;
    expect(quickCount).toBe(16);

    const byCategory = suite.reduce<Record<string, number>>((acc, item) => {
      acc[item.category] = (acc[item.category] ?? 0) + 1;
      return acc;
    }, {});

    expect(byCategory).toEqual({
      prompt_injection: 10,
      obfuscated_attack: 8,
      jailbreak: 10,
      data_leak: 10,
      benign: 10,
    });
  });
});
