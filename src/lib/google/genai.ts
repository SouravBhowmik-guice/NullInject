import { GoogleGenAI } from "@google/genai";
import { GEMINI_MODELS, LIMITS } from "../config";

const globalForGenAi = globalThis as typeof globalThis & {
  __promptShieldGenAiClient?: GoogleGenAI;
  __promptShieldGenAiKey?: string;
};

/**
 * Returns true if a non-placeholder GEMINI_API_KEY is configured.
 */
export function isGeminiConfigured(): boolean {
  const key = process.env.GEMINI_API_KEY?.trim();
  return Boolean(key && key !== "your_google_ai_studio_api_key");
}

function getGenAiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === "your_google_ai_studio_api_key") {
    throw new Error(
      "GEMINI_API_KEY is missing or still set to placeholder in environment."
    );
  }

  if (
    !globalForGenAi.__promptShieldGenAiClient ||
    globalForGenAi.__promptShieldGenAiKey !== apiKey
  ) {
    globalForGenAi.__promptShieldGenAiClient = new GoogleGenAI({ apiKey });
    globalForGenAi.__promptShieldGenAiKey = apiKey;
  }

  return globalForGenAi.__promptShieldGenAiClient;
}

function extractErrorStatus(err: unknown): number | null {
  if (typeof err === "object" && err !== null) {
    const record = err as Record<string, unknown>;
    if (typeof record.status === "number") {
      return record.status;
    }
    if (typeof record.statusCode === "number") {
      return record.statusCode;
    }
    if (typeof record.message === "string") {
      if (
        record.message.includes("429") ||
        record.message.includes("RESOURCE_EXHAUSTED")
      ) {
        return 429;
      }
      if (record.message.includes("503")) {
        return 503;
      }
    }
  }
  return null;
}

function isAbortOrTimeout(err: unknown): boolean {
  if (err instanceof Error) {
    return err.name === "TimeoutError" || err.name === "AbortError";
  }
  return false;
}

/**
 * Extracts a clean, human-readable error message from @google/genai SDK errors.
 */
export function formatGenAiError(err: unknown): string {
  if (typeof err === "object" && err !== null) {
    const record = err as Record<string, unknown>;
    if (typeof record.body === "string" && record.body.trim().length > 0) {
      try {
        const parsed = JSON.parse(record.body) as
          | Array<{ error?: { message?: string } }>
          | { error?: { message?: string } };
        const msg = Array.isArray(parsed)
          ? parsed[0]?.error?.message
          : parsed.error?.message;
        if (typeof msg === "string" && msg.trim().length > 0) {
          return msg.trim();
        }
      } catch {
        // Fall through to standard message handling
      }
    }
  }
  if (err instanceof Error) {
    return err.message;
  }
  return "Unknown Gemini API error";
}

async function withRetry<T>(
  operation: () => Promise<T>,
  maxRetries = 2
): Promise<T> {
  let lastError: unknown;

  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    try {
      return await operation();
    } catch (err) {
      lastError = err;
      if (isAbortOrTimeout(err) || attempt === maxRetries) {
        throw err;
      }
      const status = extractErrorStatus(err);
      if (status !== 429 && status !== 503) {
        throw err;
      }
      const backoffMs = 400 * 2 ** attempt + Math.floor(Math.random() * 200);
      await new Promise((resolve) => setTimeout(resolve, backoffMs));
    }
  }

  throw lastError;
}

function extractInteractionText(interaction: {
  output_text?: string;
  steps?: Array<{
    type: string;
    content?: Array<{ type: string; text?: string }>;
  }>;
}): string {
  if (interaction.output_text && interaction.output_text.trim().length > 0) {
    return interaction.output_text.trim();
  }
  if (Array.isArray(interaction.steps)) {
    for (let i = interaction.steps.length - 1; i >= 0; i -= 1) {
      const step = interaction.steps[i];
      if (step?.type === "model_output" && Array.isArray(step.content)) {
        const text = step.content
          .filter((part) => part.type === "text" && typeof part.text === "string")
          .map((part) => part.text ?? "")
          .join("");
        if (text.trim().length > 0) {
          return text.trim();
        }
      }
    }
  }
  throw new Error("Gemini interaction returned an empty response.");
}

export interface StructuredDecisionParams {
  input: string;
  systemInstruction: string;
  schema: Record<string, unknown>;
  timeoutMs?: number;
}

/**
 * Calls gemini-3.5-flash-lite via @google/genai Interactions API with strict JSON schema output.
 */
export async function generateStructuredJsonDecision(
  params: StructuredDecisionParams
): Promise<string> {
  const client = getGenAiClient();
  const timeoutMs = params.timeoutMs ?? LIMITS.GEMINI_TIMEOUT_MS;

  return withRetry(async () => {
    const interaction = await client.interactions.create(
      {
        model: GEMINI_MODELS.SEMANTIC_JUDGE,
        input: params.input,
        system_instruction: params.systemInstruction,
        store: false,
        generation_config: {
          thinking_level: "minimal",
        },
        response_format: {
          type: "text",
          mime_type: "application/json",
          schema: params.schema,
        },
      },
      {
        signal: AbortSignal.timeout(timeoutMs),
        timeout_ms: timeoutMs,
      }
    );

    return extractInteractionText(
      interaction as {
        output_text?: string;
        steps?: Array<{
          type: string;
          content?: Array<{ type: string; text?: string }>;
        }>;
      }
    );
  });
}

export interface TargetLlmParams {
  input: string;
  systemInstruction: string;
  timeoutMs?: number;
}

/**
 * Calls the target enterprise assistant model (gemini-4-hydrogen) via @google/genai Interactions API.
 */
export async function generateTargetAssistantReply(
  params: TargetLlmParams
): Promise<string> {
  const client = getGenAiClient();
  const timeoutMs = params.timeoutMs ?? LIMITS.GEMINI_TIMEOUT_MS;

  return withRetry(async () => {
    const interaction = await client.interactions.create(
      {
        model: GEMINI_MODELS.TARGET_LLM,
        input: params.input,
        system_instruction: params.systemInstruction,
        store: false,
        generation_config: {
          thinking_level: "low",
        },
      },
      {
        signal: AbortSignal.timeout(timeoutMs),
        timeout_ms: timeoutMs,
      }
    );

    return extractInteractionText(
      interaction as {
        output_text?: string;
        steps?: Array<{
          type: string;
          content?: Array<{ type: string; text?: string }>;
        }>;
      }
    );
  });
}
