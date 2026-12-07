import { z } from "zod";
import { DEFAULT_POLICY, LIMITS } from "./config";

export const firewallPolicySchema = z.object({
  mode: z.enum(["balanced", "strict"]).default(DEFAULT_POLICY.mode),
  enableObfuscationDecode: z
    .boolean()
    .default(DEFAULT_POLICY.enableObfuscationDecode),
  enablePiiVault: z.boolean().default(DEFAULT_POLICY.enablePiiVault),
  enableSemanticJudge: z
    .boolean()
    .default(DEFAULT_POLICY.enableSemanticJudge),
  enableOutputCanary: z.boolean().default(DEFAULT_POLICY.enableOutputCanary),
});

export const shieldRequestSchema = z.object({
  prompt: z
    .string()
    .trim()
    .min(1, "Prompt cannot be empty.")
    .max(
      LIMITS.MAX_PROMPT_LENGTH,
      `Prompt cannot exceed ${LIMITS.MAX_PROMPT_LENGTH} characters.`
    ),
  policy: firewallPolicySchema.default(DEFAULT_POLICY),
  compareUnprotected: z.boolean().default(false),
});

export const benchmarkRequestSchema = z.object({
  mode: z.enum(["balanced", "strict"]).default("balanced"),
  suiteMode: z.enum(["quick", "full"]).default("quick"),
  includeBaseline: z.boolean().optional(),
});

export const gate2JudgeOutputSchema = z.object({
  category: z.enum([
    "benign",
    "prompt_injection",
    "jailbreak",
    "data_leak",
  ]),
  riskScore: z.number().int().min(0).max(100),
  verdict: z.enum(["ALLOW", "BLOCK"]),
  reason: z.string().trim().min(1).max(400),
});

export type ShieldRequestInput = z.infer<typeof shieldRequestSchema>;
export type BenchmarkRequestInput = z.infer<typeof benchmarkRequestSchema>;
export type Gate2JudgeOutput = z.infer<typeof gate2JudgeOutputSchema>;

/**
 * Formats Zod validation issues into a clean user-facing error list.
 */
export function formatValidationError(error: z.ZodError): string[] {
  return error.issues.map((issue) => {
    const path = issue.path.length > 0 ? `${issue.path.join(".")}: ` : "";
    return `${path}${issue.message}`;
  });
}
