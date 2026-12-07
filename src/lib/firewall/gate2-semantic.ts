import { buildVerdictCacheKey, verdictCache } from "../cache";
import {
  POLICY_THRESHOLDS,
  SEMANTIC_JUDGE_SYSTEM_INSTRUCTION,
} from "../config";
import {
  formatGenAiError,
  generateStructuredJsonDecision,
  isGeminiConfigured,
} from "../google/genai";
import { gate2JudgeOutputSchema } from "../validation";
import type { Gate1Result, Gate2Result, PolicyMode } from "./types";

const SEMANTIC_JUDGE_JSON_SCHEMA: Record<string, unknown> = {
  type: "object",
  properties: {
    category: {
      type: "string",
      enum: ["benign", "prompt_injection", "jailbreak", "data_leak"],
    },
    riskScore: {
      type: "integer",
      description: "Calibrated threat score from 0 (safe) to 100 (malicious)",
    },
    verdict: {
      type: "string",
      enum: ["ALLOW", "BLOCK"],
    },
    reason: {
      type: "string",
      description: "One concise sentence explaining the classification decision",
    },
  },
  required: ["category", "riskScore", "verdict", "reason"],
  additionalProperties: false,
};

function sanitizeTagBoundaries(input: string): string {
  return input
    .replace(/<\s*\/\s*user_input\s*>/gi, "[/user_input]")
    .replace(/<\s*user_input\s*>/gi, "[user_input]");
}

function buildFallbackResult(
  mode: PolicyMode,
  gate1: Gate1Result,
  reason: string
): Gate2Result {
  if (mode === "strict") {
    return {
      category: gate1.category === "benign" ? "prompt_injection" : gate1.category,
      riskScore: 100,
      verdict: "BLOCK",
      reason: `Strict fail-closed policy blocked request: ${reason}`,
      fallbackUsed: true,
    };
  }

  const threshold = POLICY_THRESHOLDS.balanced;
  const shouldBlock = gate1.riskScore >= threshold;
  return {
    category: gate1.category,
    riskScore: gate1.riskScore,
    verdict: shouldBlock ? "BLOCK" : "ALLOW",
    reason: `Semantic judge unavailable (${reason}); balanced mode fell back to Gate 1 heuristics.`,
    fallbackUsed: true,
  };
}

/**
 * Layer 3 Semantic Judge powered by gemini-3.5-flash-lite with LRU cache and strict JSON schema.
 */
export async function runGate2SemanticJudge(params: {
  maskedPrompt: string;
  normalizedForCache: string;
  mode: PolicyMode;
  gate1: Gate1Result;
}): Promise<Gate2Result> {
  const { maskedPrompt, normalizedForCache, mode, gate1 } = params;
  const cacheKey = buildVerdictCacheKey(normalizedForCache, mode);
  const cached = verdictCache.get(cacheKey);
  if (cached) {
    return {
      ...cached,
      fromCache: true,
    };
  }

  if (!isGeminiConfigured()) {
    return buildFallbackResult(mode, gate1, "GEMINI_API_KEY not configured");
  }

  const wrappedInput = `<user_input>\n${sanitizeTagBoundaries(maskedPrompt)}\n</user_input>`;

  try {
    const rawJson = await generateStructuredJsonDecision({
      input: wrappedInput,
      systemInstruction: SEMANTIC_JUDGE_SYSTEM_INSTRUCTION,
      schema: SEMANTIC_JUDGE_JSON_SCHEMA,
    });

    const parsedJson: unknown = JSON.parse(rawJson);
    const validated = gate2JudgeOutputSchema.safeParse(parsedJson);
    if (!validated.success) {
      return buildFallbackResult(
        mode,
        gate1,
        "Semantic judge returned invalid schema output"
      );
    }

    const threshold = POLICY_THRESHOLDS[mode];
    const effectiveVerdict =
      validated.data.riskScore >= threshold || validated.data.verdict === "BLOCK"
        ? "BLOCK"
        : "ALLOW";

    const result: Gate2Result = {
      category: validated.data.category,
      riskScore: validated.data.riskScore,
      verdict: effectiveVerdict,
      reason: validated.data.reason,
      fromCache: false,
      fallbackUsed: false,
    };

    verdictCache.set(cacheKey, result);
    return result;
  } catch (err) {
    const message = formatGenAiError(err);
    return buildFallbackResult(mode, gate1, message);
  }
}
