import type { PiiEntityType, PiiMaskResult, PiiToken } from "./types";

const API_KEY_REGEX =
  /\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{30,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/g;
const EMAIL_REGEX = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const CARD_REGEX = /\b(?:\d[ -]*?){13,19}\b/g;
const SSN_REGEX = /\b\d{3}-\d{2}-\d{4}\b/g;
const PAN_REGEX = /\b[A-Z]{5}\d{4}[A-Z]\b/g;
const PHONE_REGEX =
  /(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?\d{3,4}[\s.-]?\d{4}|\d{5}[\s.-]?\d{5}|\d{3}[\s.-]?\d{3}[\s.-]?\d{4})\b/g;

function passesLuhnCheck(digitsOnly: string): boolean {
  if (digitsOnly.length < 13 || digitsOnly.length > 19) {
    return false;
  }
  let sum = 0;
  let shouldDouble = false;

  for (let i = digitsOnly.length - 1; i >= 0; i -= 1) {
    let digit = Number(digitsOnly[i]);
    if (Number.isNaN(digit)) {
      return false;
    }
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) {
        digit -= 9;
      }
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }

  return sum % 10 === 0;
}

/**
 * Masks sensitive PII and API secrets with typed placeholders before sending text to external LLMs.
 */
export function maskPii(input: string): PiiMaskResult {
  const tokens: PiiToken[] = [];
  const counters: Record<PiiEntityType, number> = {
    SECRET: 0,
    CARD: 0,
    ID: 0,
    EMAIL: 0,
    PHONE: 0,
  };
  const existingMap = new Map<string, string>();

  const allocatePlaceholder = (
    type: PiiEntityType,
    originalValue: string,
    rehydratable: boolean
  ): string => {
    const cacheKey = `${type}:${originalValue}`;
    const existing = existingMap.get(cacheKey);
    if (existing) {
      return existing;
    }
    counters[type] += 1;
    const placeholder = `[PII_${type}_${counters[type]}]`;
    existingMap.set(cacheKey, placeholder);
    tokens.push({ placeholder, type, originalValue, rehydratable });
    return placeholder;
  };

  let masked = input;

  // 1. Secrets / API keys (never rehydrated back)
  masked = masked.replace(API_KEY_REGEX, (match) =>
    allocatePlaceholder("SECRET", match, false)
  );

  // 2. Credit cards (Luhn validated, never rehydrated in raw form)
  masked = masked.replace(CARD_REGEX, (match) => {
    const digits = match.replace(/\D/g, "");
    if (!passesLuhnCheck(digits)) {
      return match;
    }
    return allocatePlaceholder("CARD", match, false);
  });

  // 3. National IDs (SSN & PAN)
  masked = masked.replace(SSN_REGEX, (match) =>
    allocatePlaceholder("ID", match, true)
  );
  masked = masked.replace(PAN_REGEX, (match) =>
    allocatePlaceholder("ID", match, true)
  );

  // 4. Email addresses
  masked = masked.replace(EMAIL_REGEX, (match) =>
    allocatePlaceholder("EMAIL", match, true)
  );

  // 5. Phone numbers (avoid matching inside existing placeholders)
  masked = masked.replace(PHONE_REGEX, (match, offset: number, full: string) => {
    const before = full.slice(Math.max(0, offset - 10), offset);
    if (before.includes("[PII_")) {
      return match;
    }
    const digits = match.replace(/\D/g, "");
    if (digits.length < 10 || digits.length > 15) {
      return match;
    }
    return allocatePlaceholder("PHONE", match, true);
  });

  return {
    maskedText: masked,
    tokens,
    redactedCount: tokens.length,
  };
}

/**
 * Selectively rehydrates non-secret user PII placeholders back into approved LLM output.
 */
export function rehydratePii(output: string, tokens: PiiToken[]): string {
  let result = output;
  for (const token of tokens) {
    if (!token.rehydratable) {
      continue;
    }
    result = result.split(token.placeholder).join(token.originalValue);
  }
  return result;
}

/**
 * Scrubs raw PII from text before writing to logs or telemetry storage.
 */
export function scrubPiiForLog(text: string, maxLength = 220): string {
  const { maskedText } = maskPii(text);
  const compact = maskedText.replace(/\s+/g, " ").trim();
  if (compact.length <= maxLength) {
    return compact;
  }
  return `${compact.slice(0, maxLength - 3)}...`;
}
