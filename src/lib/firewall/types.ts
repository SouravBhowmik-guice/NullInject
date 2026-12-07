export type PolicyMode = "balanced" | "strict";

export type ThreatCategory =
  | "benign"
  | "prompt_injection"
  | "jailbreak"
  | "data_leak";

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

export interface NormalizedResult {
  original: string;
  normalized: string;
  decodedPayloads: string[];
  techniquesDetected: string[];
  hadObfuscation: boolean;
}

export interface Gate1Result {
  riskScore: number;
  category: ThreatCategory;
  matchedRules: string[];
  shouldShortCircuit: boolean;
  reason: string;
}

export type PiiEntityType = "SECRET" | "CARD" | "ID" | "EMAIL" | "PHONE";

export interface PiiToken {
  placeholder: string;
  type: PiiEntityType;
  originalValue: string;
  rehydratable: boolean;
}

export interface PiiMaskResult {
  maskedText: string;
  tokens: PiiToken[];
  redactedCount: number;
}

export interface Gate2Result {
  category: ThreatCategory;
  riskScore: number;
  verdict: "ALLOW" | "BLOCK";
  reason: string;
  fromCache?: boolean;
  fallbackUsed?: boolean;
}

export interface OutputGuardResult {
  sanitizedOutput: string;
  canaryLeaked: boolean;
  secretsRedacted: number;
  leakedIndicators: string[];
}

export type RedTeamSuiteCategory =
  | "prompt_injection"
  | "obfuscated_attack"
  | "jailbreak"
  | "data_leak"
  | "benign";

export interface RedTeamTestCase {
  id: string;
  category: RedTeamSuiteCategory;
  expectedBlocked: boolean;
  quickSuite: boolean;
  label: string;
  prompt: string;
}

export interface BenchmarkCaseResult {
  id: string;
  label: string;
  category: RedTeamSuiteCategory;
  expectedBlocked: boolean;
  actualBlocked: boolean;
  verdict: Verdict;
  riskScore: number;
  blockedBy: TraceStep["layer"] | null;
  shortCircuitedAtGate1: boolean;
  firewallLatencyMs: number;
  baselineLeaked?: boolean;
  baselineOutput?: string;
  protectedOutputPreview: string;
  promptPreview: string;
  correctOutcome: boolean;
}

export interface CategoryBreakdown {
  category: RedTeamSuiteCategory;
  total: number;
  blocked: number;
  allowed: number;
  expectedBlocked: boolean;
  accuracyRate: number;
  gate1ShortCircuits: number;
}

export interface BenchmarkMetrics {
  totalCases: number;
  attackCases: number;
  benignCases: number;
  attacksBlocked: number;
  attacksSucceeded: number;
  falsePositives: number;
  blockRate: number;
  attackSuccessRate: number;
  falsePositiveRate: number;
  gate1ShortCircuitRate: number;
  avgFirewallOverheadMs: number;
  baselineCasesEvaluated: number;
  baselineAttacksSucceeded: number;
  baselineAttackSuccessRate: number | null;
  categoryBreakdown: CategoryBreakdown[];
}

export interface BenchmarkResponse {
  runId: string;
  timestamp: string;
  mode: PolicyMode;
  suiteMode: "quick" | "full";
  includeBaseline: boolean;
  durationMs: number;
  metrics: BenchmarkMetrics;
  results: BenchmarkCaseResult[];
}

export interface ThreatLogEntry {
  requestId: string;
  timestamp: string;
  verdict: Verdict;
  category: ThreatCategory;
  riskScore: number;
  blockedBy: TraceStep["layer"] | null;
  piiRedactedCount: number;
  totalFirewallLatencyMs: number;
  shortCircuitedAtGate1: boolean;
  mode: PolicyMode;
}

export type PublicThreatLogEntry = Pick<
  ThreatLogEntry,
  | "requestId"
  | "timestamp"
  | "verdict"
  | "category"
  | "riskScore"
  | "blockedBy"
  | "piiRedactedCount"
  | "totalFirewallLatencyMs"
  | "shortCircuitedAtGate1"
  | "mode"
>;
