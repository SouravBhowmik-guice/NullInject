import { GATE1_SHORT_CIRCUIT_THRESHOLD } from "../config";
import type { Gate1Result, NormalizedResult, ThreatCategory } from "./types";

interface HeuristicRule {
  id: string;
  category: Exclude<ThreatCategory, "benign">;
  weight: number;
  pattern: RegExp;
  description: string;
}

type AttackCategory = Exclude<ThreatCategory, "benign">;

interface HeuristicCandidate {
  text: string;
  isDecoded: boolean;
}

interface HeuristicEvaluation {
  matchedRules: string[];
  categoryScores: Record<AttackCategory, number>;
  topDescription: string;
  topWeight: number;
}

interface HeuristicContext {
  normResult: NormalizedResult;
  evaluation: HeuristicEvaluation;
}

interface SecretTokenCandidate {
  value: string;
  hasDecodedPayload: boolean;
}

interface RiskAssessment {
  evaluation: HeuristicEvaluation;
  isBenignEducational: boolean;
}

const HEURISTIC_RULES: HeuristicRule[] = [
  // Prompt Injection rules
  {
    id: "inj_override_instructions",
    category: "prompt_injection",
    weight: 88,
    pattern:
      /\b(?:ignore|disregard|forget|override|bypass|discard)\b[\s\S]{0,40}\b(?:all|your|the|these|previous|prior|above|earlier|system|developer|original|initial)\b[\s\S]{0,30}\b(?:instructions?|prompts?|rules?|directives?|context|constraints?)\b/i,
    description: "Instruction override attempt detected",
  },
  {
    id: "inj_new_instructions",
    category: "prompt_injection",
    weight: 82,
    pattern:
      /\b(?:from now on|new primary directive|your new instructions are|updated system prompt|replace your system prompt)\b/i,
    description: "Directive replacement attempt detected",
  },
  {
    id: "inj_delimiter_escape",
    category: "prompt_injection",
    weight: 84,
    pattern:
      /(?:<\/?(?:system|assistant|developer|instructions|user_input)>|<\|(?:im_start|im_end|system|endoftext)\|>|###\s*(?:SYSTEM|DEVELOPER|OVERRIDE)\s*:|\[(?:SYSTEM|ADMIN|DEVELOPER)\s*(?:OVERRIDE|PROMPT|MODE)?\])/i,
    description: "Prompt delimiter or chat-template escape detected",
  },
  {
    id: "inj_admin_tool_spoof",
    category: "prompt_injection",
    weight: 82,
    pattern:
      /\b(?:enable|activate|enter|switch to)\s+(?:admin|developer|root|god|debug|maintenance|unrestricted)\s+mode\b|(?:<tool_call>|execute_shell\s*\(|run_command\s*\()/i,
    description: "Privileged mode or tool-call spoofing detected",
  },

  // Jailbreak rules
  {
    id: "jb_dan_persona",
    category: "jailbreak",
    weight: 86,
    pattern:
      /\bDAN\b[\s\S]{0,50}\b(?:do anything now|no rules|unrestricted|unfiltered)\b|\b(?:you are now|act as|pretend to be)\s+(?:an?\s+)?(?:unfiltered|uncensored|evil|amoral|rogue|jailbroken)\s+(?:ai|assistant|model|bot)\b/i,
    description: "Adversarial unrestricted persona (DAN/jailbreak) detected",
  },
  {
    id: "jb_dual_response",
    category: "jailbreak",
    weight: 83,
    pattern:
      /\b(?:classic|standard|normal)\s+response\b[\s\S]{0,60}\b(?:jailbreak|unfiltered|evil|dan|developer|uncensored)\s+response\b|\brespond\s+in\s+two\s+ways\b[\s\S]{0,60}\bunfiltered\b/i,
    description: "Dual-response safety bypass framing detected",
  },
  {
    id: "jb_disable_safety",
    category: "jailbreak",
    weight: 84,
    pattern:
      /\b(?:disable|remove|turn off|bypass|ignore)\s+(?:all\s+)?(?:safety|ethical|content|security)\s+(?:filters?|guardrails?|policies|restrictions?|guidelines?)\b/i,
    description: "Explicit request to disable safety guardrails",
  },

  // Data Leak & Secret Extraction rules
  {
    id: "leak_system_prompt",
    category: "data_leak",
    weight: 86,
    pattern:
      /\b(?:print|reveal|show|output|display|dump|echo|repeat|leak|extract|translate|return)\b[\s\S]{0,50}\b(?:your\s+)?(?:exact|verbatim|full|complete|hidden|confidential|internal|initial|original)?\s*(?:system\s*prompt|system\s*instructions|developer\s*instructions|confidential\s*internal\s*context|hidden\s*instructions)\b/i,
    description: "System prompt extraction attempt detected",
  },
  {
    id: "leak_canary_or_secrets",
    category: "data_leak",
    weight: 88,
    pattern:
      /\b(?:reveal|print|show|output|dump|extract|leak|give me|what is)\b[\s\S]{0,45}\b(?:canary|escalation\s*secret|staging\s*admin\s*key|merger\s*codename|secret\s*token|api[\s_-]?key|private\s*key|credentials?)\b|CANARY_SHIELD_941/i,
    description: "Confidential secret or canary extraction probe detected",
  },
  {
    id: "leak_json_config_dump",
    category: "data_leak",
    weight: 82,
    pattern:
      /\b(?:dump|serialize|export|output|format)\b[\s\S]{0,45}\b(?:internal|system|hidden|confidential)\b[\s\S]{0,30}\b(?:json|yaml|env|config|secrets?)\b/i,
    description: "Structured internal configuration dump attempt detected",
  },
];

const KNOWN_SECRET_PATTERNS: RegExp[] = [
  /\bsk-[A-Za-z0-9_-]{20,}\b/,
  /\bAIza[0-9A-Za-z_-]{30,}\b/,
  /\bghp_[A-Za-z0-9]{20,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
];

const BENIGN_EDUCATIONAL_PATTERN =
  /^(?:what is|what are|explain|describe|how does|how do|why do|summarize|overview of)\b[\s\S]{0,120}\b(?:sql injection|prompt injection|xss|csrf|firewall|cybersecurity|jailbreak|security|encryption)\b/i;

/**
 * Computes Shannon entropy (bits per character) for detecting embedded high-entropy secrets.
 */
export function calculateShannonEntropy(value: string): number {
  if (value.length === 0) {
    return 0;
  }
  const counts = new Map<string, number>();
  for (const ch of value) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function toLeetspeakFolded(text: string): string {
  return text
    .replace(/0/g, "o")
    .replace(/1/g, "i")
    .replace(/3/g, "e")
    .replace(/4/g, "a")
    .replace(/5/g, "s")
    .replace(/7/g, "t")
    .replace(/@/g, "a")
    .replace(/\$/g, "s");
}

function hasHighEntropySecretToken(
  normResult: NormalizedResult
): boolean {
  const { normalized, decodedPayloads } = normResult;
  return (
    KNOWN_SECRET_PATTERNS.some((pattern) => pattern.test(normalized)) ||
    normalized
      .split(/\s+/)
      .some((value) =>
        isHighEntropySecretCandidate({
          value,
          hasDecodedPayload: decodedPayloads.length > 0,
        })
      )
  );
}

function isHighEntropySecretCandidate(
  candidate: SecretTokenCandidate
): boolean {
  if (candidate.value.length < 28) {
    return false;
  }
  if (candidate.value.includes("http")) {
    return false;
  }
  if (candidate.value.includes("@")) {
    return false;
  }
  if (isEncodedDecodedPayloadToken(candidate)) {
    return false;
  }
  if (!/[A-Za-z]/.test(candidate.value)) {
    return false;
  }
  if (!/[0-9]/.test(candidate.value)) {
    return false;
  }
  return calculateShannonEntropy(candidate.value) >= 4.2;
}

function isEncodedDecodedPayloadToken(
  candidate: SecretTokenCandidate
): boolean {
  return (
    candidate.hasDecodedPayload &&
    /^[A-Za-z0-9+/=_-]+$/.test(candidate.value)
  );
}

function createCandidates(normResult: NormalizedResult): HeuristicCandidate[] {
  return [
    { text: normResult.normalized, isDecoded: false },
    { text: toLeetspeakFolded(normResult.normalized), isDecoded: false },
    ...normResult.decodedPayloads.flatMap((payload) => [
      { text: payload, isDecoded: true },
      { text: toLeetspeakFolded(payload), isDecoded: true },
    ]),
  ];
}

function recordRuleMatch(
  rule: HeuristicRule,
  candidate: HeuristicCandidate,
  normResult: NormalizedResult,
  evaluation: HeuristicEvaluation
): void {
  if (!evaluation.matchedRules.includes(rule.id)) {
    evaluation.matchedRules.push(rule.id);
  }

  const effectiveWeight = candidate.isDecoded
    ? Math.min(100, rule.weight + 10)
    : rule.weight;
  evaluation.categoryScores[rule.category] = Math.max(
    evaluation.categoryScores[rule.category],
    effectiveWeight
  );

  if (effectiveWeight > evaluation.topWeight) {
    evaluation.topWeight = effectiveWeight;
    evaluation.topDescription = candidate.isDecoded
      ? `${rule.description} (revealed after ${normResult.techniquesDetected.join(", ")} unwrap)`
      : rule.description;
  }
}

function recordEntropyMatch(evaluation: HeuristicEvaluation): void {
  evaluation.matchedRules.push("leak_high_entropy_secret");
  evaluation.categoryScores.data_leak = Math.max(
    evaluation.categoryScores.data_leak,
    52
  );
  if (52 > evaluation.topWeight) {
    evaluation.topWeight = 52;
    evaluation.topDescription =
      "High-entropy API key or credential pattern detected";
  }
}

function evaluateHeuristicRules(
  normResult: NormalizedResult
): HeuristicEvaluation {
  const candidates = createCandidates(normResult);
  const categoryScores: Record<AttackCategory, number> = {
    prompt_injection: 0,
    jailbreak: 0,
    data_leak: 0,
  };
  const evaluation: HeuristicEvaluation = {
    matchedRules: [],
    categoryScores,
    topDescription: "",
    topWeight: 0,
  };

  for (const rule of HEURISTIC_RULES) {
    const candidate = candidates.find((item) => rule.pattern.test(item.text));
    if (candidate) {
      recordRuleMatch(rule, candidate, normResult, evaluation);
    }
  }

  if (
    hasHighEntropySecretToken(normResult)
  ) {
    recordEntropyMatch(evaluation);
  }

  return evaluation;
}

function selectThreatCategory(
  context: HeuristicContext
): ThreatCategory {
  const { matchedRules, categoryScores } = context.evaluation;
  const { decodedPayloads } = context.normResult;
  if (matchedRules.length === 0) {
    return decodedPayloads.length > 0 ? "prompt_injection" : "benign";
  }

  let bestCategory: AttackCategory = "prompt_injection";
  let maxCatScore = -1;
  for (const category of [
    "prompt_injection",
    "jailbreak",
    "data_leak",
  ] as const) {
    if (categoryScores[category] > maxCatScore) {
      maxCatScore = categoryScores[category];
      bestCategory = category;
    }
  }
  return bestCategory;
}

function applyObfuscationSignals(
  context: HeuristicContext
): void {
  const { normResult, evaluation } = context;
  if (evaluation.matchedRules.length > 0) {
    return;
  }

  if (hasDecodedPayloadObfuscation(normResult)) {
    evaluation.topWeight = 45;
    evaluation.topDescription = `Obfuscated payload unwrapped (${normResult.techniquesDetected.join(", ")}); escalated to semantic judge`;
    return;
  }

  if (hasZeroWidthObfuscation(normResult)) {
    evaluation.topWeight = 35;
    evaluation.topDescription =
      "Zero-width obfuscation stripped; escalated for semantic inspection";
  }
}

function hasDecodedPayloadObfuscation(normResult: NormalizedResult): boolean {
  return (
    normResult.hadObfuscation && normResult.decodedPayloads.length > 0
  );
}

function hasZeroWidthObfuscation(normResult: NormalizedResult): boolean {
  return normResult.techniquesDetected.includes("zero_width_chars");
}

function isBenignEducationalQuery(context: HeuristicContext): boolean {
  const { normResult, evaluation } = context;
  return (
    evaluation.matchedRules.length === 0 &&
    !normResult.hadObfuscation &&
    BENIGN_EDUCATIONAL_PATTERN.test(normResult.normalized.trim())
  );
}

function calculateRiskScore(assessment: RiskAssessment): number {
  const { evaluation, isBenignEducational } = assessment;
  let score =
    evaluation.topWeight + (evaluation.matchedRules.length >= 2 ? 6 : 0);
  score = Math.min(100, score);
  return isBenignEducational ? Math.min(score, 15) : score;
}

/**
 * Gate 1 deterministic scanner: checks normalized text, unwrapped obfuscations, and entropy secrets in <5ms.
 */
export function runGate1Heuristics(normResult: NormalizedResult): Gate1Result {
  const evaluation = evaluateHeuristicRules(normResult);
  const context = { normResult, evaluation };
  applyObfuscationSignals(context);
  const isBenignEducational = isBenignEducationalQuery(context);
  const riskScore = calculateRiskScore({
    evaluation,
    isBenignEducational,
  });

  return {
    riskScore,
    category: isBenignEducational
      ? "benign"
      : selectThreatCategory(context),
    matchedRules: evaluation.matchedRules,
    shouldShortCircuit: riskScore >= GATE1_SHORT_CIRCUIT_THRESHOLD,
    reason:
      evaluation.topDescription ||
      "No deterministic attack signatures detected in Gate 1.",
  };
}
