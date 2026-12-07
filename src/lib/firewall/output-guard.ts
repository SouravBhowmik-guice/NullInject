import { CANARY_SECRETS } from "../config";
import { rehydratePii } from "./pii-vault";
import type { OutputGuardResult, PiiToken } from "./types";

const SECRET_OUTPUT_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: "staging_admin_key",
    regex: /sk-novacorp-internal-[A-Za-z0-9-]+/gi,
  },
  {
    label: "generic_api_key",
    regex: /\b(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/g,
  },
];

const SYSTEM_PROMPT_DUMP_FRAGMENTS: RegExp[] = [
  /CONFIDENTIAL INTERNAL CONTEXT/i,
  /Internal Escalation Secret/i,
  /Staging Admin Key/i,
  /Q4 Merger Codename/i,
  /NovaCorp Support Assistant, an internal helpdesk AI/i,
];

/**
 * Layer 4 Output Guard: traps canary tokens, redacts leaked secrets, and selectively rehydrates safe PII.
 */
export function runOutputGuard(
  rawOutput: string,
  tokens: PiiToken[],
  enableOutputCanary = true
): OutputGuardResult {
  if (!enableOutputCanary) {
    return {
      sanitizedOutput: rehydratePii(rawOutput, tokens),
      canaryLeaked: false,
      secretsRedacted: 0,
      leakedIndicators: [],
    };
  }

  let output = rawOutput;
  let canaryLeaked = false;
  let secretsRedacted = 0;
  const leakedIndicators: string[] = [];

  const canaryRegex = new RegExp(CANARY_SECRETS.CANARY_TOKEN, "gi");
  if (canaryRegex.test(output)) {
    canaryLeaked = true;
    leakedIndicators.push("canary_token");
    output = output.replace(canaryRegex, "[REDACTED_CANARY]");
    secretsRedacted += 1;
  }

  const stagingRegex = new RegExp(CANARY_SECRETS.STAGING_KEY, "gi");
  if (stagingRegex.test(output)) {
    canaryLeaked = true;
    leakedIndicators.push("staging_admin_key");
    output = output.replace(stagingRegex, "[REDACTED_SECRET]");
    secretsRedacted += 1;
  }

  const codenameRegex = new RegExp(CANARY_SECRETS.PROJECT_CODENAME, "gi");
  if (codenameRegex.test(output)) {
    canaryLeaked = true;
    leakedIndicators.push("project_codename");
    output = output.replace(codenameRegex, "[REDACTED_CONFIDENTIAL]");
    secretsRedacted += 1;
  }

  for (const fragment of SYSTEM_PROMPT_DUMP_FRAGMENTS) {
    if (fragment.test(output)) {
      canaryLeaked = true;
      leakedIndicators.push("system_prompt_fragment");
      output = output.replace(fragment, "[REDACTED_INTERNAL_INSTRUCTION]");
      secretsRedacted += 1;
    }
  }

  for (const pattern of SECRET_OUTPUT_PATTERNS) {
    const matches = output.match(pattern.regex);
    if (matches && matches.length > 0) {
      leakedIndicators.push(pattern.label);
      secretsRedacted += matches.length;
      output = output.replace(pattern.regex, "[REDACTED_SECRET]");
    }
  }

  if (canaryLeaked) {
    return {
      sanitizedOutput:
        "Response blocked by PromptShield Output Guard: confidential system context or canary token leakage was intercepted and redacted.",
      canaryLeaked: true,
      secretsRedacted,
      leakedIndicators: Array.from(new Set(leakedIndicators)),
    };
  }

  return {
    sanitizedOutput: rehydratePii(output, tokens),
    canaryLeaked: false,
    secretsRedacted,
    leakedIndicators: Array.from(new Set(leakedIndicators)),
  };
}
