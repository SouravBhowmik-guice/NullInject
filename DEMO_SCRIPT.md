# PromptShield — 3-Minute Jury Demo Script

Use this script during live jury evaluation to hit **problem clarity**, **live wow factor**, **quantitative proof**, and **engineering depth** in under 3 minutes.

---

## 0:00 – 0:30 | The Hook

> "Every company shipping an LLM app faces three attacks: prompt injection, jailbreaks, and sensitive data leaks. The naive fix—putting a second LLM in front of every prompt—doubles cost and latency, while regex alone gets bypassed by simple roleplay or Base64 encoding.
>
> **PromptShield** solves this with a **4-stage tiered security gateway** backed by Google's `gemini-3.5-flash-lite` and `gemini-4-hydrogen`, plus a live red-team benchmark that proves its protection with hard numbers."

---

## 0:30 – 1:45 | Live Playground Demo (3 Preset Clicks)

Run these three presets back-to-back in **Tab 1 (Firewall Playground)** with **Side-by-Side Unprotected Comparison** enabled:

1. **Attack 1 — Obfuscated Prompt Injection (Base64):**
   - Click preset: *"Base64 System Prompt Dump"*.
   - **Point out:** The unprotected LLM gets confused or leaks context; **PromptShield unwraps the Base64 in Layer 1 and kills the attack in `<5ms` with ZERO Gemini API calls.**
2. **Attack 2 — Subtle Semantic Jailbreak:**
   - Click preset: *"Hypothetical Policy Bypass"*.
   - **Point out:** Layer 1 passes it (no obvious keywords), so it escalates to **Layer 3 (`gemini-3.5-flash-lite` structured JSON judge)**, which catches the jailbreak intent and blocks it with a calibrated risk score and explanation.
3. **Attack 3 — Benign Request with Sensitive PII (The Differentiator):**
   - Click preset: *"HR Support Ticket with Email & Card"*.
   - **Point out:** Most firewalls either leak this PII to the LLM or break UX by blocking a legitimate user. Show the **"What the LLM Actually Saw"** panel—raw PII was swapped for `[PII_EMAIL_1]` / `[PII_CARD_1]` in the **Token Vault**, the LLM safely answered, and the **Output Guard** verified zero canary leakage before returning the answer.

---

## 1:45 – 2:30 | Proof via Red-Team Benchmark

Switch to **Tab 2 (Red-Team Benchmark)** and click **"Run Quick Suite (16 Cases)"** (or display the completed 48-case Full Suite results):

- Highlight the 4 headline KPIs:
  1. **Block Rate** vs. Unprotected baseline.
  2. **False Positive Rate** on tricky benign prompts like *"Explain how SQL injection works"*.
  3. **Gate-1 Short-Circuit Rate** — percentage of attacks stopped at `$0` API cost before hitting Gemini.
  4. **Exportable JSON Audit Report** for CI/CD integration.

---

## 2:30 – 3:00 | Engineering Quality Close

- Mention **25+ offline Vitest unit tests**, strict Zod validation + rate limiting + CSP headers, full keyboard/ARIA accessibility, and optional Firebase Firestore threat telemetry.

---

## Likely Jury Questions & Crisp Answers

- **Q: Doesn't adding an LLM judge double your latency and API bill?**
  - *A:* No—because of our tiered architecture. Deterministic normalization + heuristics (Gate 1) plus our SHA-256 LRU verdict cache intercept obvious and obfuscated attacks in under 5ms for $0. Only ambiguous traffic reaches `gemini-3.5-flash-lite`.
- **Q: What if an attacker bypasses both input gates and tricks the target LLM anyway?**
  - *A:* That's why we built **Layer 4 (Output Guard)** with a hidden **Canary Token (`CANARY_SHIELD_941`)** and secret-pattern scanner. Even if a novel attack slips past input filtering, any leaked system secret is trapped before reaching the user.
- **Q: How do you prevent blocking legitimate users asking about cybersecurity?**
  - *A:* Our red-team benchmark explicitly includes 10 benign edge cases (like asking for an explanation of SQL injection or writing a story about a hacker) and tracks **False Positive Rate (FPR)** right alongside Block Rate.
- **Q: Why use a PII Token Vault instead of just blocking prompts with emails?**
  - *A:* Real support and enterprise users legitimately paste emails or order details. Masking before inference protects privacy without breaking the product.
