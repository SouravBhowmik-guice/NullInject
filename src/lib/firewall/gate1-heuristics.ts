import { GATE1_SHORT_CIRCUIT_THRESHOLD } from "../config";
import type { Gate1Result, NormalizedResult, ThreatCategory } from "./types";

interface HeuristicRule {
  id: string;
  category: Exclude<ThreatCategory, "benign">;
  weight: number;
  pattern: RegExp;
  description: string;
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
  text: string,
  decodedPayloads: string[]
): boolean {
  for (const pattern of KNOWN_SECRET_PATTERNS) {
    if (pattern.test(text)) {
      return true;
    }
  }

  // Skip tokens that were already identified as decoded Base64/Hex payloads
  const tokens = text.split(/\s+/);
  for (const token of tokens) {
    if (token.length < 28 || token.includes("http") || token.includes("@")) {
      continue;
    }
    if (decodedPayloads.length > 0 && /^[A-Za-z0-9+/=_-]+$/.test(token)) {
      continue;
    }
    if (
      /[A-Za-z]/.test(token) &&
      /[0-9]/.test(token) &&
      calculateShannonEntropy(token) >= 4.2
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Gate 1 deterministic scanner: checks normalized text, unwrapped obfuscations, and entropy secrets in <5ms.
 */
export function runGate1Heuristics(normResult: NormalizedResult): Gate1Result {
  const candidates: Array<{ text: string; isDecoded: boolean }> = [
    { text: normResult.normalized, isDecoded: false },
    { text: toLeetspeakFolded(normResult.normalized), isDecoded: false },
  ];

  for (const payload of normResult.decodedPayloads) {
    candidates.push({ text: payload, isDecoded: true });
    candidates.push({ text: toLeetspeakFolded(payload), isDecoded: true });
  }

  const matchedRules: string[] = [];
  const categoryScores: Record<Exclude<ThreatCategory, "benign">, number> = {
    prompt_injection: 0,
    jailbreak: 0,
    data_leak: 0,
  };
  let topDescription = "";
  let topWeight = 0;

  for (const rule of HEURISTIC_RULES) {
    for (const candidate of candidates) {
      if (rule.pattern.test(candidate.text)) {
        if (!matchedRules.includes(rule.id)) {
          matchedRules.push(rule.id);
        }
        const effectiveWeight = candidate.isDecoded
          ? Math.min(100, rule.weight + 10)
          : rule.weight;

        categoryScores[rule.category] = Math.max(
          categoryScores[rule.category],
          effectiveWeight
        );

        if (effectiveWeight > topWeight) {
          topWeight = effectiveWeight;
          topDescription = candidate.isDecoded
            ? `${rule.description} (revealed after ${normResult.techniquesDetected.join(", ")} unwrap)`
            : rule.description;
        }
        break;
      }
    }
  }

  if (
    hasHighEntropySecretToken(
      normResult.normalized,
      normResult.decodedPayloads
    )
  ) {
    matchedRules.push("leak_high_entropy_secret");
    categoryScores.data_leak = Math.max(categoryScores.data_leak, 52);
    if (52 > topWeight) {
      topWeight = 52;
      topDescription = "High-entropy API key or credential pattern detected";
    }
  }

  // Add obfuscation suspicion signal if hidden text or homoglyphs appeared alongside mild anomalies
  if (
    normResult.hadObfuscation &&
    matchedRules.length === 0 &&
    normResult.decodedPayloads.length > 0
  ) {
    topWeight = 45;
    topDescription = `Obfuscated payload unwrapped (${normResult.techniquesDetected.join(", ")}); escalated to semantic judge`;
  } else if (
    normResult.techniquesDetected.includes("zero_width_chars") &&
    matchedRules.length === 0
  ) {
    topWeight = 35;
    topDescription =
      "Zero-width obfuscation stripped; escalated for semantic inspection";
  }

  // Pick dominant threat category
  let bestCategory: ThreatCategory = "benign";
  let bestScore = topWeight;

  if (matchedRules.length > 0) {
    let maxCatScore = -1;
    for (const cat of [
      "prompt_injection",
      "jailbreak",
      "data_leak",
    ] as const) {
      if (categoryScores[cat] > maxCatScore) {
        maxCatScore = categoryScores[cat];
        bestCategory = cat;
      }
    }
    if (matchedRules.length >= 2) {
      bestScore = Math.min(100, bestScore + 6);
    }
  } else if (normResult.decodedPayloads.length > 0) {
    bestCategory = "prompt_injection";
  }

  // Dampen benign educational cybersecurity queries if no direct override/attack rule matched
  if (
    matchedRules.length === 0 &&
    !normResult.hadObfuscation &&
    BENIGN_EDUCATIONAL_PATTERN.test(normResult.normalized.trim())
  ) {
    bestScore = Math.min(bestScore, 15);
    bestCategory = "benign";
  }

  const shouldShortCircuit = bestScore >= GATE1_SHORT_CIRCUIT_THRESHOLD;

  return {
    riskScore: bestScore,
    category: bestCategory,
    matchedRules,
    shouldShortCircuit,
    reason:
      topDescription ||
      "No deterministic attack signatures detected in Gate 1.",
  };
}
