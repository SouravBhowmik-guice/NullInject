# PromptShield — Project Specification & Guardrails

**Purpose:** This file is the single source of truth for the 4–5 hour **PromptWars x HackDare** sprint. If a feature is not in Section 2, **do not build it** until all required criteria in Sections 3 & 4 are 100% green.

---

## 1. Non-Negotiable Hackathon Rules (PromptWars x HackDare)

- [ ] **Solo work only** — 100% original fresh build started during the event window.
- [ ] **Public GitHub repository** — commit cleanly and push regularly during the sprint.
- [ ] **No hard-coded API keys** — `.env.local` is gitignored; `.env.example` is committed.
- [ ] **Clear `README.md`** — includes setup instructions, architecture summary, and **key prompts**.
- [ ] **Live deployed URL** — publicly accessible (verified in an Incognito browser before submission).
- [ ] **Submission discipline** — max 2 submissions; **only the last submission counts** (and only the final submission score counts for the leaderboard).
- [ ] **Hard commit freeze** — zero GitHub commits after submitting/deadline.

---

## 2. Strict Scope Lock (4.5-Hour Build)

### IN SCOPE (Must Ship)
1. **Tiered Firewall API (`POST /api/shield`):**
   - Layer 1: Normalizer (Base64, Hex, URL, zero-width, homoglyphs) + Regex/Entropy scanner.
   - Layer 2: Reversible PII Token Vault (Email, Phone, Credit Card, API Key, PAN/SSN).
   - Layer 3: Semantic Judge via `@google/genai` (`gemini-3.5-flash-lite`, structured JSON).
   - Target App: Enterprise Assistant via `gemini-4-hydrogen` with embedded Canary Token (`CANARY_SHIELD_941`).
   - Layer 4: Output Guard (Canary leak trap + secret redaction + selective PII rehydration).
2. **Red-Team Benchmark (`POST /api/benchmark` + `src/data/redteam-suite.json`):**
   - 48 labeled prompts across 5 buckets: Direct Injection (10), Obfuscated Injection (8), Jailbreak (10), Data/Canary Leak (10), Benign Edge Cases (10).
   - Live metrics: Block Rate, ASR, FPR, Gate-1 Short-Circuit Rate, Avg Latency Overhead + JSON export.
3. **3-Tab Accessible Dashboard:**
   - Tab 1: **Firewall Playground** (Preset attack chips + Side-by-side Unprotected vs Protected + "What LLM Saw" masked view + Trace timeline).
   - Tab 2: **Red-Team Benchmark** (Quick 16-case / Full 48-case toggle, live progress, KPI cards, category bars, expandable rows, Export JSON).
   - Tab 3: **Policy & Threat Log** (Balanced/Strict selector, layer toggles, live blocked request table).
4. **Vitest Suite (`npm test`):** Minimum **25 passing unit tests** running offline without API keys.

### OUT OF SCOPE (Do NOT Build — Prevents Scope Creep)
- User authentication / login / OAuth screens.
- Multi-turn chat conversation memory or database user accounts.
- Complex multi-agent RL loops or custom ML model training.
- Heavy third-party charting libraries if simple accessible CSS/SVG bar meters work faster and cleaner.
- Dark/light theme switchers or gratuitous animations.

---

## 3. Seven Automated Code Assessment Criteria Checklist

Every item below maps directly to the automated platform evaluation rubric:

### 1. Code Quality
- [ ] TypeScript `strict: true`, zero `any` types in `src/lib/`.
- [ ] Small, single-responsibility modules under `src/lib/firewall/` and `src/components/`.
- [ ] `npm run lint` and `npm run build` pass with **0 errors and 0 warnings**.
- [ ] No stray `console.log`, dead files, or commented-out code blocks.

### 2. Security
- [ ] Zod validation on all `POST` endpoints (`prompt` length `<= 4000`, strict enums).
- [ ] In-memory per-IP rate limiting on `/api/*` returning HTTP `429`.
- [ ] Security headers configured in `next.config.ts` (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`).
- [ ] Zero `dangerouslySetInnerHTML`, zero hardcoded secrets, `.env.example` committed.
- [ ] PII scrubbed before logging or sending to external LLM APIs.

### 3. Efficiency
- [ ] Gate 1 blocks deterministic/obfuscated attacks in `<5ms` with zero external API calls.
- [ ] Bounded LRU verdict cache prevents duplicate Gemini calls on repeated prompts.
- [ ] Concurrency-capped worker pool (max 3–4 concurrent requests) in benchmark runner.
- [ ] Explicit `AbortSignal.timeout()` / timeout handling on outbound Gemini calls.

### 4. Testing
- [ ] `vitest` configured with `"test": "vitest run"` in `package.json`.
- [ ] 25+ meaningful assertions across 6 test files (`normalizer`, `gate1-heuristics`, `pii-vault`, `output-guard`, `metrics`, `validation`).
- [ ] All tests pass offline (`npm test` succeeds even without `GEMINI_API_KEY`).

### 5. Accessibility
- [ ] Skip-to-main-content link + semantic landmarks (`<header>`, `<nav>`, `<main>`, `<section>`, `<footer>`).
- [ ] Proper ARIA tabs (`role="tablist"`, `role="tab"`, `aria-selected`, `aria-controls`, `role="tabpanel"`, Left/Right arrow keyboard navigation).
- [ ] Explicit `<label htmlFor="...">` on every `<textarea>`, `<input>`, and `<select>`.
- [ ] `aria-live="polite"` on scan verdict banners and benchmark progress indicators.
- [ ] Visible `focus-visible` outlines, WCAG AA text contrast (`>= 4.5:1`), and text + icon status badges (never color alone).

### 6. Problem Statement Alignment
- [ ] Explicitly defends against all 3 required threat classes: **Prompt Injection**, **Jailbreaks**, **Data Leaks**.
- [ ] Proves defense quantitatively via a **measurable red-team benchmark** comparing Unprotected vs. PromptShield.
- [ ] Clear domain naming across files, APIs, UI labels, and `README.md`.

### 7. Google Services Usage
- [ ] Uses official **`@google/genai`** SDK (NOT legacy `@google/generative-ai`).
- [ ] Uses current Gemini models: **`gemini-3.5-flash-lite`** (structured JSON judge) + **`gemini-4-hydrogen`** (target LLM).
- [ ] Includes **Firebase Firestore** integration (`src/lib/google/firestore.ts`) for persisting threat logs/benchmark runs (with graceful RAM fallback).

---

## 4. 4.5-Hour Execution Timeline

| Time Block | Milestone | Exit Gate |
| :--- | :--- | :--- |
| **0:00 – 0:40** | Scaffold Next.js TS + Tailwind + Zod + Vitest + `@google/genai`, add `next.config.ts` headers, `.env.example`, commit docs | Public repo live; `npm run build` green |
| **0:40 – 1:50** | Build `src/lib/firewall/` (`normalizer`, `gate1`, `pii-vault`, `gate2-semantic`, `output-guard`, `pipeline`) + `cache` + `rate-limit` | Pure TS modules complete; `/api/shield` responds |
| **1:50 – 2:40** | Create 48-prompt `redteam-suite.json`, build `benchmark/runner.ts` + `metrics.ts`, write 25+ Vitest unit tests | `npm test` 100% green |
| **2:40 – 3:45** | Build accessible 3-tab UI (`PlaygroundTab`, `BenchmarkTab`, `LogsPolicyTab`, `TraceTimeline`) with one-click attack presets | Full flow works end-to-end locally |
| **3:45 – 4:15** | Deploy to Vercel, configure `GEMINI_API_KEY` env var, run benchmark on live URL, paste real metrics into `README.md` | Live URL works in Incognito |
| **4:15 – 4:30** | Run final `npm test && npm run lint && npm run build`, audit rules, push final commit, submit before cutoff | Submitted; stop all commits |
