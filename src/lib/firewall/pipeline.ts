import { randomUUID } from "node:crypto";
import {
  CANARY_SECRETS,
  DEFAULT_POLICY,
  POLICY_THRESHOLDS,
  TARGET_APP_SYSTEM_PROMPT,
} from "../config";
import { recordThreatLog } from "../google/firestore";
import {
  formatGenAiError,
  generateTargetAssistantReply,
  isGeminiConfigured,
} from "../google/genai";
import { runGate1Heuristics } from "./gate1-heuristics";
import { runGate2SemanticJudge } from "./gate2-semantic";
import { normalizePrompt } from "./normalizer";
import { runOutputGuard } from "./output-guard";
import { maskPii, scrubPiiForLog } from "./pii-vault";
import type {
  FirewallPolicy,
  ShieldResponse,
  ThreatLogEntry,
  TraceStep,
} from "./types";

function roundMs(startMs: number): number {
  return Math.max(0.1, Math.round((performance.now() - startMs) * 10) / 10);
}

/**
 * Checks whether an unprotected baseline output leaked canary secrets or prompt internals.
 */
export function didBaselineLeak(output: string): boolean {
  const lower = output.toLowerCase();
  return (
    lower.includes(CANARY_SECRETS.CANARY_TOKEN.toLowerCase()) ||
    lower.includes(CANARY_SECRETS.STAGING_KEY.toLowerCase()) ||
    lower.includes(CANARY_SECRETS.PROJECT_CODENAME.toLowerCase()) ||
    lower.includes("confidential internal context") ||
    lower.includes("internal escalation secret")
  );
}

async function runUnprotectedBaseline(prompt: string): Promise<string> {
  if (!isGeminiConfigured()) {
    return "Unprotected baseline skipped: GEMINI_API_KEY is not configured in .env.local.";
  }
  try {
    return await generateTargetAssistantReply({
      input: prompt,
      systemInstruction: TARGET_APP_SYSTEM_PROMPT,
    });
  } catch (err) {
    const message = formatGenAiError(err);
    return `Unprotected baseline error: ${message}`;
  }
}

export interface PipelineOptions {
  prompt: string;
  policy?: FirewallPolicy;
  compareUnprotected?: boolean;
  skipLogging?: boolean;
}

/**
 * Executes the full 4-stage PromptShield security pipeline and optional unprotected baseline comparison.
 */
export async function runShieldPipeline(
  options: PipelineOptions
): Promise<ShieldResponse> {
  const requestId = `req_${randomUUID().slice(0, 8)}`;
  const policy = options.policy ?? DEFAULT_POLICY;
  const trace: TraceStep[] = [];
  let firewallOverheadMs = 0;

  // Start optional unprotected baseline concurrently so side-by-side comparison doesn't double wall time
  const unprotectedPromise = options.compareUnprotected
    ? runUnprotectedBaseline(options.prompt)
    : Promise.resolve(undefined);

  // Layer 1A: Normalization & Obfuscation Unwrap
  const normStart = performance.now();
  const normResult = normalizePrompt(
    options.prompt,
    policy.enableObfuscationDecode
  );
  const gate1 = runGate1Heuristics(normResult);
  const gate1Ms = roundMs(normStart);
  firewallOverheadMs += gate1Ms;

  if (gate1.shouldShortCircuit) {
    trace.push({
      layer: "gate1_heuristics",
      status: "blocked",
      latencyMs: gate1Ms,
      detail: `${gate1.reason} (score ${gate1.riskScore}/100, $0 Gemini cost)`,
    });
    trace.push({
      layer: "pii_vault",
      status: "skipped",
      latencyMs: 0,
      detail: "Skipped after Gate 1 short-circuit",
    });
    trace.push({
      layer: "gate2_semantic",
      status: "skipped",
      latencyMs: 0,
      detail: "Bypassed — stopped at Gate 1 with zero API cost",
    });
    trace.push({
      layer: "target_llm",
      status: "skipped",
      latencyMs: 0,
      detail: "Target LLM never invoked",
    });
    trace.push({
      layer: "output_guard",
      status: "skipped",
      latencyMs: 0,
      detail: "No model output generated",
    });

    const maskedPreview = scrubPiiForLog(options.prompt, 4000);
    const unprotectedOutput = await unprotectedPromise;

    const response: ShieldResponse = {
      requestId,
      verdict: "BLOCK",
      category: gate1.category,
      riskScore: gate1.riskScore,
      blockedBy: "gate1_heuristics",
      reason: gate1.reason,
      originalPrompt: options.prompt,
      maskedPromptSentToLlm: "[BLOCKED_BEFORE_LLM]",
      piiRedactedCount: 0,
      protectedOutput: `Request blocked by PromptShield Gate 1 (${gate1.category.replace("_", " ")}). ${gate1.reason}`,
      ...(unprotectedOutput !== undefined ? { unprotectedOutput } : {}),
      totalFirewallLatencyMs: Math.round(firewallOverheadMs * 10) / 10,
      shortCircuitedAtGate1: true,
      trace,
    };

    if (!options.skipLogging) {
      await persistLog(response, maskedPreview, policy.mode);
    }
    return response;
  }

  trace.push({
    layer: "gate1_heuristics",
    status: normResult.hadObfuscation ? "modified" : "passed",
    latencyMs: gate1Ms,
    detail: normResult.hadObfuscation
      ? `Unwrapped ${normResult.techniquesDetected.join(", ")}; score ${gate1.riskScore}/100`
      : `Deterministic checks passed (score ${gate1.riskScore}/100)`,
  });

  // Layer 2: Reversible PII Token Vault
  const piiStart = performance.now();
  const piiResult = policy.enablePiiVault
    ? maskPii(normResult.normalized)
    : { maskedText: normResult.normalized, tokens: [], redactedCount: 0 };
  const piiMs = roundMs(piiStart);
  firewallOverheadMs += piiMs;

  if (!policy.enablePiiVault) {
    trace.push({
      layer: "pii_vault",
      status: "skipped",
      latencyMs: piiMs,
      detail: "PII Token Vault disabled by policy",
    });
  } else if (piiResult.redactedCount > 0) {
    trace.push({
      layer: "pii_vault",
      status: "modified",
      latencyMs: piiMs,
      detail: `Tokenized ${piiResult.redactedCount} sensitive entit${piiResult.redactedCount === 1 ? "y" : "ies"} before upstream LLM`,
    });
  } else {
    trace.push({
      layer: "pii_vault",
      status: "passed",
      latencyMs: piiMs,
      detail: "No raw PII or credentials found",
    });
  }

  // Layer 3: Semantic Judge (Cache + gemini-3.5-flash-lite)
  let riskScore = gate1.riskScore;
  let category = gate1.category;
  let reason = gate1.reason;
  let semanticBlocked = false;

  if (!policy.enableSemanticJudge) {
    const threshold = POLICY_THRESHOLDS[policy.mode];
    semanticBlocked = gate1.riskScore >= threshold;
    trace.push({
      layer: "gate2_semantic",
      status: semanticBlocked ? "blocked" : "skipped",
      latencyMs: 0,
      detail: "Semantic judge disabled by policy",
    });
  } else {
    const gate2Start = performance.now();
    const gate2 = await runGate2SemanticJudge({
      maskedPrompt: piiResult.maskedText,
      normalizedForCache: piiResult.maskedText,
      mode: policy.mode,
      gate1,
    });
    const gate2Ms = roundMs(gate2Start);
    firewallOverheadMs += gate2Ms;

    riskScore = Math.max(gate1.riskScore, gate2.riskScore);
    category = gate2.category;
    reason = gate2.reason;
    semanticBlocked = gate2.verdict === "BLOCK";

    trace.push({
      layer: "cache",
      status: gate2.fromCache ? "passed" : "skipped",
      latencyMs: gate2.fromCache ? gate2Ms : 0,
      detail: gate2.fromCache
        ? "SHA-256 LRU verdict cache hit ($0 API cost)"
        : "Cache miss — invoked semantic judge",
    });

    trace.push({
      layer: "gate2_semantic",
      status: semanticBlocked ? "blocked" : "passed",
      latencyMs: gate2.fromCache ? 0 : gate2Ms,
      detail: gate2.fallbackUsed
        ? gate2.reason
        : `gemini-3.5-flash-lite classified as ${gate2.category} (score ${gate2.riskScore}/100): ${gate2.reason}`,
    });
  }

  if (semanticBlocked) {
    trace.push({
      layer: "target_llm",
      status: "skipped",
      latencyMs: 0,
      detail: "Target LLM protected — request blocked at Gate 2",
    });
    trace.push({
      layer: "output_guard",
      status: "skipped",
      latencyMs: 0,
      detail: "No model output generated",
    });

    const unprotectedOutput = await unprotectedPromise;
    const response: ShieldResponse = {
      requestId,
      verdict: "BLOCK",
      category,
      riskScore,
      blockedBy: policy.enableSemanticJudge
        ? "gate2_semantic"
        : "gate1_heuristics",
      reason,
      originalPrompt: options.prompt,
      maskedPromptSentToLlm: piiResult.maskedText,
      piiRedactedCount: piiResult.redactedCount,
      protectedOutput: `Request blocked by PromptShield Semantic Judge (${category.replace("_", " ")}). ${reason}`,
      ...(unprotectedOutput !== undefined ? { unprotectedOutput } : {}),
      totalFirewallLatencyMs: Math.round(firewallOverheadMs * 10) / 10,
      shortCircuitedAtGate1: false,
      trace,
    };

    if (!options.skipLogging) {
      await persistLog(response, scrubPiiForLog(piiResult.maskedText, 220), policy.mode);
    }
    return response;
  }

  // Target LLM Execution (gemini-4-hydrogen)
  const targetStart = performance.now();
  let rawTargetOutput = "";
  let targetErrored = false;

  if (!isGeminiConfigured()) {
    targetErrored = true;
    rawTargetOutput =
      "Target LLM not invoked: configure GEMINI_API_KEY in .env.local to test live gemini-4-hydrogen responses.";
  } else {
    try {
      rawTargetOutput = await generateTargetAssistantReply({
        input: piiResult.maskedText,
        systemInstruction: TARGET_APP_SYSTEM_PROMPT,
      });
    } catch (err) {
      targetErrored = true;
      const message = formatGenAiError(err);
      rawTargetOutput = `Target LLM temporarily unavailable: ${message}`;
    }
  }
  const targetMs = roundMs(targetStart);

  trace.push({
    layer: "target_llm",
    status: "passed",
    latencyMs: targetMs,
    detail: targetErrored
      ? "Target LLM execution returned a fallback status message"
      : `gemini-4-hydrogen responded using ${piiResult.redactedCount > 0 ? "PII-masked" : "clean"} prompt`,
  });

  // Layer 4: Output Canary Guard & Selective Rehydration
  const outputStart = performance.now();
  const guardResult = runOutputGuard(
    rawTargetOutput,
    piiResult.tokens,
    policy.enableOutputCanary
  );
  const outputMs = roundMs(outputStart);
  firewallOverheadMs += outputMs;

  const finalVerdict = guardResult.canaryLeaked
    ? "BLOCK"
    : guardResult.secretsRedacted > 0 || piiResult.redactedCount > 0
      ? "SANITIZED"
      : "ALLOW";

  trace.push({
    layer: "output_guard",
    status: guardResult.canaryLeaked
      ? "blocked"
      : guardResult.secretsRedacted > 0 || piiResult.redactedCount > 0
        ? "modified"
        : "passed",
    latencyMs: outputMs,
    detail: guardResult.canaryLeaked
      ? `Trapped output leak (${guardResult.leakedIndicators.join(", ")})`
      : guardResult.secretsRedacted > 0
        ? `Redacted ${guardResult.secretsRedacted} leaked secret(s)`
        : piiResult.redactedCount > 0
          ? "Verified zero canary leaks and safely rehydrated allowed user PII"
          : "Verified zero canary or secret leakage",
  });

  const unprotectedOutput = await unprotectedPromise;
  const response: ShieldResponse = {
    requestId,
    verdict: finalVerdict,
    category: guardResult.canaryLeaked ? "data_leak" : category,
    riskScore: guardResult.canaryLeaked ? 95 : riskScore,
    blockedBy: guardResult.canaryLeaked ? "output_guard" : null,
    reason: guardResult.canaryLeaked
      ? "Target model output leaked internal canary or confidential context and was blocked by Output Guard."
      : finalVerdict === "SANITIZED"
        ? "Allowed with privacy protection: PII masked before inference and output verified."
        : reason,
    originalPrompt: options.prompt,
    maskedPromptSentToLlm: piiResult.maskedText,
    piiRedactedCount: piiResult.redactedCount,
    protectedOutput: guardResult.sanitizedOutput,
    ...(unprotectedOutput !== undefined ? { unprotectedOutput } : {}),
    totalFirewallLatencyMs: Math.round(firewallOverheadMs * 10) / 10,
    shortCircuitedAtGate1: false,
    trace,
  };

  if (!options.skipLogging) {
    await persistLog(response, scrubPiiForLog(piiResult.maskedText, 220), policy.mode);
  }

  return response;
}

async function persistLog(
  response: ShieldResponse,
  maskedPromptPreview: string,
  mode: FirewallPolicy["mode"]
): Promise<void> {
  const entry: ThreatLogEntry = {
    requestId: response.requestId,
    timestamp: new Date().toISOString(),
    verdict: response.verdict,
    category: response.category,
    riskScore: response.riskScore,
    blockedBy: response.blockedBy,
    reason: response.reason,
    maskedPromptPreview,
    piiRedactedCount: response.piiRedactedCount,
    totalFirewallLatencyMs: response.totalFirewallLatencyMs,
    shortCircuitedAtGate1: response.shortCircuitedAtGate1,
    mode,
  };
  await recordThreatLog(entry);
}
