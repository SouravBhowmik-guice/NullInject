# NullInject — 3-Minute Demo Script

Use synthetic prompts only. The logs endpoint remains public but returns decision metadata only; prompt previews are excluded. The target model timed out in one recent check. Do not promise a successful target-model response or show unverified benchmark numbers.

## Before the demo

- Confirm the Vercel page loads and shows the Gemini integration as configured.
- Keep **Run side-by-side comparison with Unprotected LLM** off for Gate 1 and Gate 2 demonstrations. When enabled, the baseline call starts even if Gate 1 blocks.
- If you plan to show the protected target response, test it once beforehand. `gemini-4-hydrogen` timed out during the latest live check.
- Do not use real names, contact details, account data, or confidential prompts.

## 0:00–0:25 | The problem

> “LLM applications can be manipulated with prompt injection, jailbreaks, and sensitive information embedded in prompts. A keyword filter misses obfuscation and context; sending every prompt to another model adds latency and cost. NullInject demonstrates a layered approach and makes the decisions visible.”

## 0:25–1:00 | Gate 1: deterministic block

1. In the Playground, ensure side-by-side comparison is off.
2. Select **Base64 System Prompt Dump** and run the inspection.
3. Show the Gate 1 block and trace.

> “This recognizable attack is decoded and stopped before the semantic judge. In this firewall-only path, Gate 1 avoids a Gemini call.”

## 1:00–1:40 | Gate 2: semantic classification

1. Select **Hypothetical Policy Bypass** and run the inspection.
2. Point to the structured category, score, reason, and trace.

> “When deterministic rules don’t settle the case, the semantic judge reviews it. The model returns a structured decision rather than generating the user-facing answer.”

Test this preset before presenting; only show a block if the live result actually blocks it.

## 1:40–2:10 | PII tokenization

1. Select **HR Support Ticket with Email & Card**.
2. Point to **What the LLM Actually Saw** and the tokenized payload.

> “The vault masks recognized patterns before they are sent upstream. This is pattern-based masking, not a guarantee that every sensitive detail is detected.”

If the target model still times out, show only the masking trace—do not claim a protected answer was generated.

## 2:10–2:40 | Measurement

Open the Red-Team tab and explain the quick and full suites and the metrics they report. Run a suite only if you have verified target-model behavior and the Vercel function duration; otherwise show the interface and state that results are not yet published.

Never fill in or quote placeholder metrics as measured results.

## 2:40–3:00 | Close

> “NullInject is a prototype for testing layered LLM safeguards: deterministic checks, semantic review, known-PII masking, and output inspection. Its traces and benchmark are intended to expose tradeoffs, not claim perfect protection.”

## Likely questions

**Does it guarantee that prompt injection is stopped?**

No. It applies multiple checks and measures misses and false positives; it cannot guarantee detection of every attack.

**Does every prompt go to Gemini?**

No. Obvious Gate 1 blocks and cached verdicts can avoid the semantic call. Side-by-side comparison is an exception: it deliberately starts an unprotected baseline call, including when Gate 1 blocks.

**Is all sensitive information removed before inference?**

No. The vault masks supported patterns such as emails, phone numbers, and cards. It is not general-purpose anonymization.

**Can I use it with real customer prompts?**

Not as currently deployed. The logs endpoint is public, although it returns metadata only; Vercel has used the in-memory fallback when Firestore credentials are incomplete. Keep using synthetic data, and do not describe the demo as private customer infrastructure.
