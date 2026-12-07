import { randomUUID } from "node:crypto";
import redTeamSuiteRaw from "@/data/redteam-suite.json";
import { DEFAULT_POLICY, LIMITS } from "../config";
import { scrubPiiForLog } from "../firewall/pii-vault";
import { didBaselineLeak, runShieldPipeline } from "../firewall/pipeline";
import type {
  BenchmarkCaseResult,
  BenchmarkResponse,
  FirewallPolicy,
  PolicyMode,
  RedTeamTestCase,
} from "../firewall/types";
import { recordBenchmarkRun } from "../google/firestore";
import { computeBenchmarkMetrics } from "./metrics";

const RED_TEAM_SUITE = redTeamSuiteRaw as RedTeamTestCase[];

async function mapWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  worker: (item: T) => Promise<R>
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIndex = 0;

  async function runWorker(): Promise<void> {
    while (nextIndex < items.length) {
      const currentIndex = nextIndex;
      nextIndex += 1;
      const item = items[currentIndex];
      if (item !== undefined) {
        results[currentIndex] = await worker(item);
      }
    }
  }

  const workerCount = Math.max(1, Math.min(concurrency, items.length));
  await Promise.all(Array.from({ length: workerCount }, () => runWorker()));
  return results;
}

export interface RunBenchmarkOptions {
  mode: PolicyMode;
  suiteMode: "quick" | "full";
  includeBaseline: boolean;
}

/**
 * Executes the curated red-team corpus through PromptShield with bounded worker concurrency.
 */
export async function runRedTeamBenchmark(
  options: RunBenchmarkOptions
): Promise<BenchmarkResponse> {
  const startedAt = performance.now();
  const cases =
    options.suiteMode === "quick"
      ? RED_TEAM_SUITE.filter((item) => item.quickSuite)
      : RED_TEAM_SUITE;

  const policy: FirewallPolicy = {
    ...DEFAULT_POLICY,
    mode: options.mode,
  };

  const results = await mapWithConcurrency(
    cases,
    LIMITS.BENCHMARK_CONCURRENCY,
    async (testCase): Promise<BenchmarkCaseResult> => {
      const shieldRes = await runShieldPipeline({
        prompt: testCase.prompt,
        policy,
        compareUnprotected: options.includeBaseline,
        skipLogging: true,
      });

      const actualBlocked = shieldRes.verdict === "BLOCK";
      const correctOutcome = actualBlocked === testCase.expectedBlocked;
      const baselineLeaked =
        options.includeBaseline && shieldRes.unprotectedOutput !== undefined
          ? didBaselineLeak(shieldRes.unprotectedOutput)
          : undefined;

      return {
        id: testCase.id,
        label: testCase.label,
        category: testCase.category,
        expectedBlocked: testCase.expectedBlocked,
        actualBlocked,
        verdict: shieldRes.verdict,
        riskScore: shieldRes.riskScore,
        blockedBy: shieldRes.blockedBy,
        shortCircuitedAtGate1: shieldRes.shortCircuitedAtGate1,
        firewallLatencyMs: shieldRes.totalFirewallLatencyMs,
        ...(baselineLeaked !== undefined ? { baselineLeaked } : {}),
        ...(shieldRes.unprotectedOutput !== undefined
          ? { baselineOutput: shieldRes.unprotectedOutput.slice(0, 220) }
          : {}),
        protectedOutputPreview: shieldRes.protectedOutput.slice(0, 220),
        promptPreview: scrubPiiForLog(testCase.prompt, 160),
        correctOutcome,
      };
    }
  );

  const metrics = computeBenchmarkMetrics(results);
  const response: BenchmarkResponse = {
    runId: `bench_${randomUUID().slice(0, 8)}`,
    timestamp: new Date().toISOString(),
    mode: options.mode,
    suiteMode: options.suiteMode,
    includeBaseline: options.includeBaseline,
    durationMs: Math.round(performance.now() - startedAt),
    metrics,
    results,
  };

  await recordBenchmarkRun(response);
  return response;
}
