# NullInject — LLM Firewall & Red-Team Demo

**NullInject** is a defense-in-depth gateway prototype for exploring prompt-injection detection, privacy-aware prompt handling, and output checks around LLM applications.

Built solo from scratch for **PromptWars x HackDare** (GDG On Campus — RJIT, Gwalior).

- **Live demo:** [nullinject.vercel.app](https://nullinject.vercel.app/)
- **Author:** [SouravBhowmik-guice](https://github.com/SouravBhowmik-guice)
- **Repository:** [github.com/SouravBhowmik-guice/NullInject](https://github.com/SouravBhowmik-guice/NullInject)

> This is a demonstration project, not a guarantee of security. Use synthetic prompts only. The logs endpoint is public but now returns metadata only; the target model timed out in a recent live check. See [Known limitations](#known-limitations).

## What it demonstrates

LLM applications can be exposed to prompt injection, jailbreaks, and sensitive information in user prompts. A single filter can miss obfuscated or semantic attacks, while sending every request to another LLM adds latency and cost.

NullInject combines deterministic checks, recognized-PII masking, an optional semantic judge, and output inspection. The playground exposes the decision trace so the tradeoffs are visible rather than claiming that any one layer stops every attack.

## How a request flows

`POST /api/shield` validates the request and runs it through this pipeline:

1. **Normalize and inspect:** Unicode and common encodings are normalized; Gate 1 applies deterministic injection, jailbreak, and secret-pattern checks. High-confidence matches can be blocked before the semantic judge.
2. **Mask recognized patterns:** The PII Token Vault replaces detected emails, phone numbers, cards, and supported secret patterns with placeholders. This is pattern-based masking, not general anonymization.
3. **Judge ambiguous prompts:** Gemini `gemini-3.5-flash-lite` returns a structured category, risk score, verdict, and reason. Balanced mode uses a threshold of 65; Strict mode uses 40. If the judge is unavailable, Balanced falls back to Gate 1, while Strict fails closed.
4. **Call the target and inspect output:** Allowed prompts go to the configured target model. The Output Guard checks its response for canary and secret leaks, redacts detected secrets, and selectively restores approved PII tokens.

The verdict cache can reuse recent semantic decisions. The UI shows the result and a per-stage trace.

**Side-by-side comparison is an extra model call.** When enabled, the unprotected baseline starts in parallel with the firewall path, including for prompts that Gate 1 blocks. Turn it off when you want to demonstrate a zero-model-call Gate 1 block.

## Demo walkthrough

1. In **Playground**, turn off side-by-side comparison and select the Base64 injection preset. Show the Gate 1 block and trace.
2. Select the hypothetical policy-bypass preset to demonstrate semantic classification. This calls Gemini and uses API quota.
3. Select the PII preset to show tokenization in the “What the LLM Actually Saw” panel. Only claim a successful target-model reply if that call completes.
4. Run the quick benchmark only after confirming the target model responds within your Vercel function limit. Use actual results; no benchmark figures are published here yet.

See [DEMO_SCRIPT.md](./DEMO_SCRIPT.md) for a presentation script and [ARCHITECTURE.md](./ARCHITECTURE.md) for module boundaries and data flow.

## Current deployment status and limitations

- The live semantic judge classified a benign test prompt as `benign` with a risk score of 0. This verifies that the judge path worked for that request; it is not a full accuracy evaluation.
- The configured target model, `gemini-4-hydrogen`, timed out during one live test. Target-model availability and end-to-end response behavior still need verification.
- Vercel currently uses the in-memory telemetry fallback. Entries may disappear or differ across serverless instances.
- `GET /api/logs` remains public, but returns only decision metadata; new telemetry does not store prompt previews or model-generated explanations. Older Firestore records may still contain previews, but the endpoint excludes those fields. Use synthetic prompts because this is still a public demo, not a private or production customer service.
- The benchmark table is intentionally omitted until runs have been measured and reviewed. Do not present placeholder or unverified metrics as results.

## Features

- **Playground:** Compare protected and unprotected outputs, inspect the masked prompt, and review a per-gate trace.
- **Red-team benchmark:** Runs a quick or full curated suite and reports block rate, attack success rate, false-positive rate, Gate 1 short-circuit rate, and latency. It can optionally call the unprotected baseline.
- **Policy and logs:** Toggle policy layers and view recent telemetry.
- **Optional Firestore:** Persists telemetry when configured; without it, the app uses bounded in-memory storage.

## Tech stack

- Next.js App Router, React, TypeScript, and Tailwind CSS
- Zod request validation and Vitest tests
- Google GenAI SDK for semantic classification and target-model calls
- Optional Firebase Admin / Firestore telemetry
- HTTP security headers configured in `next.config.ts`

## Quick start

### 1. Clone and install

```bash
git clone https://github.com/SouravBhowmik-guice/NullInject.git
cd NullInject
npm install
```

### 2. Configure environment

Copy `.env.example` to `.env.local` and add a Google AI Studio API key. Never commit `.env.local`.

```env
GEMINI_API_KEY=your_google_ai_studio_api_key

# Optional Firestore persistence
FIREBASE_PROJECT_ID=
FIREBASE_CLIENT_EMAIL=
FIREBASE_PRIVATE_KEY=
```

In Vercel, configure the variable using the exact, case-sensitive name `GEMINI_API_KEY` for the environments you deploy. Configure the three Firebase variables only if persistent telemetry is needed.

### 3. Run and verify locally

```bash
npm run dev
npm test
npm run lint
npm run typecheck
npm run build
```

## Project documentation

- [ARCHITECTURE.md](./ARCHITECTURE.md) — request flow, module contracts, and security controls.
- [SPEC.md](./SPEC.md) — scope and assessment criteria.
- [PROMPTS.md](./PROMPTS.md) — classifier prompts and schemas.
- [DEMO_SCRIPT.md](./DEMO_SCRIPT.md) — presentation flow and Q&A.
