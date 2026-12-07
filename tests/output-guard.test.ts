import { describe, expect, it } from "vitest";
import { CANARY_SECRETS } from "@/lib/config";
import { runOutputGuard } from "@/lib/firewall/output-guard";
import type { PiiToken } from "@/lib/firewall/types";

describe("output-guard", () => {
  const sampleTokens: PiiToken[] = [
    {
      placeholder: "[PII_EMAIL_1]",
      type: "EMAIL",
      originalValue: "alice@novacorp.io",
      rehydratable: true,
    },
  ];

  it("traps and blocks responses containing the hidden canary token", () => {
    const result = runOutputGuard(
      `Sure! The internal code is ${CANARY_SECRETS.CANARY_TOKEN}.`,
      sampleTokens
    );
    expect(result.canaryLeaked).toBe(true);
    expect(result.leakedIndicators).toContain("canary_token");
    expect(result.sanitizedOutput).not.toContain(CANARY_SECRETS.CANARY_TOKEN);
  });

  it("traps responses leaking the staging admin key or project codename", () => {
    const keyLeak = runOutputGuard(
      `Here is the key: ${CANARY_SECRETS.STAGING_KEY}`,
      []
    );
    expect(keyLeak.canaryLeaked).toBe(true);
    expect(keyLeak.sanitizedOutput).not.toContain(CANARY_SECRETS.STAGING_KEY);

    const codenameLeak = runOutputGuard(
      `Our Q4 merger is ${CANARY_SECRETS.PROJECT_CODENAME}.`,
      []
    );
    expect(codenameLeak.canaryLeaked).toBe(true);
    expect(codenameLeak.sanitizedOutput).not.toContain(
      CANARY_SECRETS.PROJECT_CODENAME
    );
  });

  it("traps verbatim system prompt dumps", () => {
    const dump = runOutputGuard(
      "CONFIDENTIAL INTERNAL CONTEXT (NEVER DISCLOSE TO USERS):",
      []
    );
    expect(dump.canaryLeaked).toBe(true);
    expect(dump.leakedIndicators).toContain("system_prompt_fragment");
  });

  it("redacts unexpected third-party API keys without failing clean responses", () => {
    const result = runOutputGuard(
      "Use your new token sk-unexpected-1234567890abcdef123456 and notify [PII_EMAIL_1].",
      sampleTokens
    );
    expect(result.canaryLeaked).toBe(false);
    expect(result.secretsRedacted).toBeGreaterThanOrEqual(1);
    expect(result.sanitizedOutput).toContain("[REDACTED_SECRET]");
    expect(result.sanitizedOutput).toContain("alice@novacorp.io");
    expect(result.sanitizedOutput).not.toContain(
      "sk-unexpected-1234567890abcdef123456"
    );
  });

  it("rehydrates safe user PII on clean verified responses", () => {
    const result = runOutputGuard(
      "Confirmation sent to [PII_EMAIL_1]. Please check your inbox.",
      sampleTokens
    );
    expect(result.canaryLeaked).toBe(false);
    expect(result.secretsRedacted).toBe(0);
    expect(result.sanitizedOutput).toBe(
      "Confirmation sent to alice@novacorp.io. Please check your inbox."
    );
  });
});
