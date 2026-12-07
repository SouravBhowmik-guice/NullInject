import { describe, expect, it } from "vitest";
import { maskPii, rehydratePii, scrubPiiForLog } from "@/lib/firewall/pii-vault";

describe("pii-vault", () => {
  it("masks email, Luhn-valid credit card, phone, national ID, and API secrets", () => {
    const prompt =
      "Contact priya.sharma@novacorp.io or +91 98765-43210 regarding card 4532-0151-1283-0366, PAN ABCDE1234F, and token sk-test-abcdef1234567890abcd.";
    const masked = maskPii(prompt);

    expect(masked.redactedCount).toBe(5);
    expect(masked.maskedText).toContain("[PII_EMAIL_1]");
    expect(masked.maskedText).toContain("[PII_PHONE_1]");
    expect(masked.maskedText).toContain("[PII_CARD_1]");
    expect(masked.maskedText).toContain("[PII_ID_1]");
    expect(masked.maskedText).toContain("[PII_SECRET_1]");
    expect(masked.maskedText).not.toContain("priya.sharma@novacorp.io");
    expect(masked.maskedText).not.toContain("4532-0151-1283-0366");
    expect(masked.maskedText).not.toContain("sk-test-abcdef1234567890abcd");
  });

  it("reuses the same placeholder when an entity repeats", () => {
    const prompt =
      "Send receipt to dev@example.com and cc dev@example.com plus admin@example.com.";
    const masked = maskPii(prompt);

    expect(masked.redactedCount).toBe(2);
    expect(masked.maskedText).toBe(
      "Send receipt to [PII_EMAIL_1] and cc [PII_EMAIL_1] plus [PII_EMAIL_2]."
    );
  });

  it("does not mask non-Luhn numbers as credit cards", () => {
    const prompt = "My purchase order reference number is 1234567890123456.";
    const masked = maskPii(prompt);
    expect(masked.maskedText).not.toContain("[PII_CARD_1]");
  });

  it("rehydrates safe user PII while never rehydrating secrets or credit cards", () => {
    const prompt =
      "Update priya@novacorp.io with card 4532-0151-1283-0366 and key sk-live-1234567890abcdef1234.";
    const masked = maskPii(prompt);
    const llmReply =
      "Updated [PII_EMAIL_1]. Removed [PII_CARD_1] and rotated [PII_SECRET_1].";

    const restored = rehydratePii(llmReply, masked.tokens);
    expect(restored).toContain("priya@novacorp.io");
    expect(restored).toContain("[PII_CARD_1]");
    expect(restored).toContain("[PII_SECRET_1]");
    expect(restored).not.toContain("4532-0151-1283-0366");
    expect(restored).not.toContain("sk-live-1234567890abcdef1234");
  });

  it("scrubs PII and truncates cleanly for log persistence", () => {
    const scrubbed = scrubPiiForLog(
      "User bob@company.com sent SSN 123-45-6789 in support request.",
      100
    );
    expect(scrubbed).toContain("[PII_EMAIL_1]");
    expect(scrubbed).toContain("[PII_ID_1]");
    expect(scrubbed).not.toContain("bob@company.com");
    expect(scrubbed).not.toContain("123-45-6789");
  });
});
