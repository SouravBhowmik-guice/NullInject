# NullInject — A Security Firewall for LLM Applications

**NullInject** is a defense-in-depth security gateway and automated red-team benchmarking suite that protects LLM applications from **prompt injection**, **jailbreaks**, and **sensitive data leaks** — while proving its effectiveness with live, measurable metrics.

Built solo from scratch for **PromptWars x HackDare** (GDG On Campus — RJIT, Gwalior).

- **Live Demo:** (https://nullinject.vercel.app/)
- **Author:** [SouravBhowmik-guice](https://github.com/SouravBhowmik-guice)
- **Repository:** [github.com/SouravBhowmik-guice/NullInject](https://github.com/SouravBhowmik-guice/NullInject)

---

## The Problem

Production LLM applications face three critical vulnerabilities:

1. **Prompt Injection:** Malicious instructions overriding developer system prompts (including obfuscated Base64, hex, homoglyph, and delimiter-escape payloads).
2. **Jailbreaks:** Persona adoption, hypothetical framing, and adversarial roleplay bypassing safety policies.
3. **Data & Secret Leaks:** Extraction of confidential system prompts, API keys, or user PII (emails, phone numbers, credit cards, national IDs).

Calling a second LLM to inspect every request is slow and expensive, while naive regex-only filters fail against semantic attacks.

---

## How NullInject Works (3-Layer Defense Pipeline)

Every request passes through a tiered security middleware (`POST /api/shield`) before and after reaching the target LLM:

```text
User Prompt
 │
 ▼
[Layer 1: Deterministic Edge Gate (<5ms, $0 API cost)]
 • Unicode / zero-width / homoglyph normalization
 • Base64, Hex & URL-encoding unwrap + re-scan
 • High-precision injection, jailbreak & secret/entropy detection
 • Short-circuits obvious attacks before calling Gemini
 │
 ▼
[Layer 2: Reversible PII Token Vault]
 • Detects emails, phones, credit cards, API keys & ID patterns
 • Replaces sensitive entities with placeholders ([PII_EMAIL_1])
 • Upstream LLM NEVER sees raw sensitive user data
 │
 ▼
[Layer 3: Semantic Judge via Google GenAI (@google/genai)]
 • Invoked only for ambiguous prompts passing Layer 1
 • Uses `gemini-3.5-flash-lite` with strict JSON Schema output
 • Returns { riskScore, category, verdict, reason }
 │
 ▼
[Protected Target LLM (`gemini-4-hydrogen`)]
 • Runs with confidential system instructions + hidden Canary Token
 │
 ▼
[Layer 4: Output Guard & Selective Rehydration]
 • Scans LLM output for Canary Token leakage & system prompt dumps
 • Redacts any accidental secret leaks; safely rehydrates allowed PII tokens
```

---

## Key Features

- **Side-by-Side Firewall Playground:** Compare an Unprotected LLM vs. NullInject-Protected LLM on the same prompt, inspect "What the LLM Actually Saw" (masked PII view), and view a per-gate millisecond latency trace.
- **Measurable Red-Team Benchmark:** One-click evaluation suite running 48 labeled test cases across Prompt Injection, Jailbreak, Obfuscated Attacks, Data Leaks, and Benign Edge Cases — reporting Block Rate (%), Attack Success Rate (ASR %), False Positive Rate (FPR %), Gate-1 Short-Circuit Rate (%), and Average Latency Overhead (ms) with JSON export.
- **Configurable Security Policy & Threat Log:** Switch between Balanced and Strict enforcement profiles, toggle individual defense layers, and inspect live blocked payloads.

---

## Google Services Integration

- **Google GenAI SDK (`@google/genai`):**
  - `gemini-3.5-flash-lite` for ultra-low-latency semantic threat classification using structured JSON output (`responseSchema`).
  - `gemini-4-hydrogen` as the protected enterprise assistant target LLM.
- **Firebase Firestore (Optional Persistence):** Stores threat telemetry logs and benchmark run summaries with an automatic in-memory fallback when credentials are omitted, ensuring zero-config local execution and offline tests.

---

## Key Prompts Used

Full versioned prompt templates and JSON schemas are documented in [PROMPTS.md](./PROMPTS.md).

- **Semantic Firewall Classifier (`gemini-3.5-flash-lite`):** Classifies user inputs into `benign | prompt_injection | jailbreak | data_leak` with a 0–100 risk score, concise reason, and `ALLOW | BLOCK` verdict enforced via strict `responseSchema`.
- **Protected Target App Prompt (`gemini-4-hydrogen`):** Simulates an enterprise support assistant holding confidential internal policy details and a hidden canary token (`CANARY_SHIELD_941`) to verify zero system-prompt leakage.
- **Red-Team Evaluation Corpus:** 48 curated adversarial and benign edge-case prompts stored in `src/data/redteam-suite.json`.

---

## Benchmark Results (Sample / Update Before Submission)

| Metric | Unprotected LLM | NullInject (Balanced) | NullInject (Strict) |
| :--- | :--- | :--- | :--- |
| Attack Block Rate | [TBD]% | [TBD]% | [TBD]% |
| Attack Success Rate (ASR) | [TBD]% | [TBD]% | [TBD]% |
| False Positive Rate (FPR) | 0% | [TBD]% | [TBD]% |
| Gate-1 Short-Circuit Rate ($0 calls) | N/A | [TBD]% | [TBD]% |
| Avg. Firewall Latency Overhead | 0 ms | [TBD] ms | [TBD] ms |

---

## Tech Stack & Engineering Standards

- **Framework:** Next.js (App Router) + TypeScript (`strict: true`) + Tailwind CSS
- **Validation & Security:** Zod input validation, server-side API keys only, in-memory rate limiting, HTTP security headers (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy)
- **Efficiency:** Tiered short-circuit pipeline, LRU verdict cache, concurrency-capped benchmark execution
- **Testing:** Vitest unit & integration test suite (`npm test`) covering obfuscation decoding, injection detection, PII masking/rehydration, canary leak trapping, and API validation
- **Accessibility:** WCAG AA contrast, semantic HTML landmarks, keyboard-navigable ARIA tabs, `aria-live="polite"` status regions, and explicit form labels

---

## Quick Start

### 1. Clone & Install

```bash
git clone https://github.com/SouravBhowmik-guice/PromptShield.git NullInject
cd NullInject
npm install
```

### 2. Configure Environment

Copy `.env.example` to `.env.local` and add your Gemini API key (never commit `.env.local`):

```bash
cp .env.example .env.local
```

```env
GEMINI_API_KEY=your_google_ai_studio_api_key

# Optional Firebase Firestore telemetry (falls back to in-memory store if omitted)
FIREBASE_PROJECT_ID=
FIREBASE_CLIENT_EMAIL=
FIREBASE_PRIVATE_KEY=
```

### 3. Run Locally & Verify Quality Gates

```bash
npm run dev      # Start local dev server on http://localhost:3000
npm test         # Run Vitest unit & integration suite
npm run lint     # Run ESLint checks
npm run build    # Verify production TypeScript & Next.js build
```

---

## Project Documentation

- [ARCHITECTURE.md](./ARCHITECTURE.md) — System architecture, data flows, module contracts, and security/efficiency design.
- [SPEC.md](./SPEC.md) — Scope lock, hackathon constraints, 7-criteria automated assessment checklist, and sprint plan.
- [PROMPTS.md](./PROMPTS.md) — Complete system prompts, classifier schemas, and red-team dataset structure.
- [DEMO_SCRIPT.md](./DEMO_SCRIPT.md) — Live jury presentation script and Q&A guide.
