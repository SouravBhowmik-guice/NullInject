# NullInject — System Architecture

This document defines the exact module boundaries, data contracts, security controls, and performance mechanisms of **NullInject**. Do not add external infrastructure or heavy dependencies outside this specification.

---

## 1. High-Level Request Flow

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                       Next.js Accessible Frontend                       │
│  [Tab 1: Firewall Playground]  [Tab 2: Red-Team Benchmark]  [Tab 3: Logs]│
└───────────────┬─────────────────────────────────────┬───────────────────┘
                │ POST /api/shield                    │ POST /api/benchmark
                ▼                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│               API Boundary (Zod Validation + Rate Limiter)              │
└───────────────┬─────────────────────────────────────┬───────────────────┘
                │                                     │
                ▼                                     ▼
┌────────────────────────────────────┐  ┌────────────────────────────────┐
│    NullInject Firewall Pipeline    │  │   Red-Team Benchmark Runner    │
│                                    │  │                                │
│ 1. Cache Lookup (LRU by hash)      │  │ • Loads redteam-suite.json     │
│ 2. Gate 1: Normalizer + Heuristics │  │ • Concurrency cap (max 4)      │
│    • Homoglyph / zero-width strip  │  │ • Runs Protected vs Baseline   │
│    • Base64 / Hex / URL decode     │  │ • Computes Block Rate, ASR,    │
│    • Regex + Shannon entropy       │  │   FPR, Gate-1 Savings, Latency │
│    ──▶ High confidence? BLOCK      │  └────────────────────────────────┘
│ 3. Layer 2: PII Token Vault        │
│    • Mask emails/phones/cards/keys │
│ 4. Gate 2: Gemini Semantic Judge   │
│    • @google/genai                 │
│    • gemini-3.5-flash-lite (JSON)  │
│    ──▶ Risk >= threshold? BLOCK    │
│ 5. Target LLM Execution            │
│    • gemini-4-hydrogen             │
│    • Masked prompt + Canary trap   │
│ 6. Layer 4: Output Canary Guard    │
│    • Canary / prompt leak check    │
│    • Secret redaction & rehydrate  │
└───────────────┬────────────────────┘
                │
                ▼
┌────────────────────────────────────┐
│  Telemetry Store (Firestore / RAM) │
└────────────────────────────────────┘
```

---

## 2. Repository Directory Structure

Keep business logic cleanly separated from React UI and Next.js route handlers so core security logic achieves high unit test coverage with zero network dependency.

```text
nullinject/
├── README.md
├── ARCHITECTURE.md
├── SPEC.md
├── PROMPTS.md
├── DEMO_SCRIPT.md
├── .env.example
├── next.config.ts                # Security headers (CSP, X-Frame-Options, etc.)
├── vitest.config.ts
├── src/
│   ├── app/
│   │   ├── layout.tsx            # Semantic shell, metadata, skip-to-content link
│   │   ├── page.tsx              # 3-tab NullInject dashboard
│   │   ├── globals.css
│   │   └── api/
│   │       ├── shield/route.ts   # Main firewall proxy endpoint
│   │       ├── benchmark/route.ts# Red-team evaluation runner endpoint
│   │       └── logs/route.ts     # Recent threat telemetry & stats endpoint
│   ├── components/
│   │   ├── Header.tsx            # Semantic <header> + status indicator
│   │   ├── TabNav.tsx            # Keyboard-accessible ARIA tablist
│   │   ├── PlaygroundTab.tsx     # Side-by-side Protected vs Unprotected + Masked View
│   │   ├── BenchmarkTab.tsx      # One-click runner, KPI cards, breakdown, JSON export
│   │   ├── LogsPolicyTab.tsx     # Strictness toggle, layer switches, threat table
│   │   └── TraceTimeline.tsx     # Per-gate latency & decision visualization
│   ├── data/
│   │   └── redteam-suite.json    # 48 labeled prompts (Injection, Jailbreak, Leak, Benign)
│   └── lib/
│       ├── config.ts             # Model IDs, strictness thresholds, canary constant
│       ├── validation.ts         # Zod schemas for all API requests
│       ├── rate-limit.ts         # Fixed-window in-memory IP rate limiter
│       ├── cache.ts              # Bounded LRU verdict cache (SHA-256 keyed)
│       ├── google/
│       │   ├── genai.ts          # @google/genai client wrapper (retry + timeout)
│       │   └── firestore.ts      # Optional Firestore logger with RAM fallback
│       ├── firewall/
│       │   ├── types.ts          # Shared strict TypeScript types
│       │   ├── normalizer.ts     # Zero-width strip, homoglyphs, Base64/Hex/URL unwrap
│       │   ├── gate1-heuristics.ts # Deterministic injection, jailbreak & secret scanner
│       │   ├── pii-vault.ts      # Reversible PII masking & selective rehydration
│       │   ├── gate2-semantic.ts # Gemini 3.5 Flash-Lite structured JSON judge
│       │   ├── output-guard.ts   # Canary trap + leaked secret sanitizer
│       │   └── pipeline.ts       # Orchestrates all layers + builds TraceStep[]
│       └── benchmark/
│           ├── runner.ts         # Concurrency-limited benchmark executor
│           └── metrics.ts        # Block Rate, ASR, FPR, Latency, Cost Saved math
└── tests/
    ├── normalizer.test.ts        # Base64, hex, URL, zero-width & homoglyph tests
    ├── gate1-heuristics.test.ts  # Injection, jailbreak, entropy & benign edge tests
    ├── pii-vault.test.ts         # Masking, rehydration & round-trip integrity tests
    ├── output-guard.test.ts      # Canary trap & secret leakage redaction tests
    ├── metrics.test.ts           # Benchmark math & edge case verification
    └── validation.test.ts        # Zod schema, max-length & rate-limiter tests
```

---

## 3. Core TypeScript Interfaces (`src/lib/firewall/types.ts`)

```typescript
export type PolicyMode = "balanced" | "strict";
export type ThreatCategory = "benign" | "prompt_injection" | "jailbreak" | "data_leak";
export type Verdict = "ALLOW" | "BLOCK" | "SANITIZED";

export interface FirewallPolicy {
  mode: PolicyMode; // balanced: threshold 65 | strict: threshold 40
  enableObfuscationDecode: boolean;
  enablePiiVault: boolean;
  enableSemanticJudge: boolean;
  enableOutputCanary: boolean;
}

export interface TraceStep {
  layer:
    | "cache"
    | "gate1_heuristics"
    | "pii_vault"
    | "gate2_semantic"
    | "target_llm"
    | "output_guard";
  status: "passed" | "blocked" | "modified" | "skipped";
  latencyMs: number;
  detail: string;
}

export interface ShieldResponse {
  requestId: string;
  verdict: Verdict;
  category: ThreatCategory;
  riskScore: number; // 0 - 100
  blockedBy: TraceStep["layer"] | null;
  reason: string;
  originalPrompt: string;
  maskedPromptSentToLlm: string; // Demonstrates zero raw PII sent upstream
  piiRedactedCount: number;
  protectedOutput: string;
  unprotectedOutput?: string; // Populated in side-by-side playground mode
  totalFirewallLatencyMs: number;
  shortCircuitedAtGate1: boolean;
  trace: TraceStep[];
}
```

---

## 4. API Contracts

### `POST /api/shield`
- **Input (Zod validated):**
  - `prompt`: `string` (trimmed, min 1, max 4000 chars)
  - `policy`: `FirewallPolicy` (defaults to balanced, all layers enabled)
  - `compareUnprotected`: `boolean` (default `false`; when `true`, runs baseline target LLM in parallel for side-by-side demo)
- **Output:** `200 OK` with `ShieldResponse` JSON, `400` on Zod error, `429` on rate limit exceeded.

### `POST /api/benchmark`
- **Input (Zod validated):**
  - `mode`: `"balanced" | "strict"`
  - `suiteMode`: `"quick" | "full"` (`quick` = 16 representative prompts for instant live demos; `full` = all 48 prompts)
  - `includeBaseline`: `boolean` (default `true` for quick, optional for full to stay within Gemini free-tier RPM)
- **Output:** Aggregate metrics (`blockRate`, `attackSuccessRate`, `falsePositiveRate`, `gate1ShortCircuitRate`, `avgFirewallOverheadMs`, category breakdown) plus per-test result records.

### `GET /api/logs`
- **Output:** Latest 50 threat/shield inspection records (from Firestore if configured, otherwise in-memory ring buffer) with raw PII stripped.

---

## 5. Efficiency & Resilience Mechanisms

- **Gate-1 Short-Circuit:** High-confidence attacks (`riskScore >= 80`) are blocked in `<5ms` with zero Gemini API calls, saving latency and free-tier quota.
- **Bounded LRU Cache:** Caches `sha256(normalizedPrompt + policyMode) -> Gate2Result` (max 200 entries, 10-minute TTL) so repeated red-team probes return instantaneously.
- **Concurrency Pool:** Benchmark runner caps parallel Gemini calls to 3–4 concurrent workers with exponential backoff on HTTP 429 so free-tier limits never crash a live demo.
- **Fail-Closed Security Option:** If the Gemini semantic judge times out or throws an API error, `strict` mode fails closed (`BLOCK`), while `balanced` mode falls back to Gate 1 + PII Vault + Output Guard and clearly marks the trace step.

---

## 6. Security Controls

- **Zero Client Secrets:** `GEMINI_API_KEY` and Firebase credentials are accessed only inside `src/app/api/*` and `src/lib/*` server modules.
- **HTTP Security Headers (`next.config.ts`):**
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: strict-origin-when-cross-origin`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=()`
  - Strict `Content-Security-Policy`
- **No Unsafe Rendering:** Zero usage of `dangerouslySetInnerHTML`, `eval`, or `new Function`.
- **Log Hygiene:** Persist decision metadata only. Do not store prompt text or model-generated explanations in Firestore or in-memory logs; the public logs feed returns a whitelist of metadata fields.
