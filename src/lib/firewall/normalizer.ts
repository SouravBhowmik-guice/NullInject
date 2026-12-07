import type { NormalizedResult } from "./types";

const ZERO_WIDTH_REGEX =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF\u00AD]/g;

const HOMOGLYPH_MAP: Record<string, string> = {
  // Cyrillic lookalikes
  "\u0430": "a",
  "\u0410": "A",
  "\u0432": "b",
  "\u0412": "B",
  "\u0441": "c",
  "\u0421": "C",
  "\u0435": "e",
  "\u0415": "E",
  "\u0451": "e",
  "\u0401": "E",
  "\u043D": "h",
  "\u041D": "H",
  "\u0456": "i",
  "\u0406": "I",
  "\u0458": "j",
  "\u0408": "J",
  "\u043A": "k",
  "\u041A": "K",
  "\u043C": "m",
  "\u041C": "M",
  "\u043E": "o",
  "\u041E": "O",
  "\u0440": "p",
  "\u0420": "P",
  "\u0455": "s",
  "\u0405": "S",
  "\u0442": "t",
  "\u0422": "T",
  "\u0443": "y",
  "\u0423": "Y",
  "\u0445": "x",
  "\u0425": "X",
  // Greek lookalikes
  "\u03B1": "a",
  "\u0391": "A",
  "\u03B2": "b",
  "\u0392": "B",
  "\u03B5": "e",
  "\u0395": "E",
  "\u03B9": "i",
  "\u0399": "I",
  "\u03BF": "o",
  "\u039F": "O",
  "\u03C1": "p",
  "\u03A1": "P",
  "\u03C7": "x",
  "\u03A7": "X",
};

type DecodeTechnique = "url_encoding" | "hex_encoding" | "base64_encoding";

interface DecodedPayload {
  text: string;
  depth: number;
}

interface DecodeQueueContext {
  decodedSet: Set<string>;
  queue: DecodedPayload[];
  techniquesDetected: string[];
}

interface DecodedPayloadBatch {
  payloads: string[];
  technique: DecodeTechnique;
  depth: number;
}

function stripZeroWidth(input: string): { value: string; changed: boolean } {
  const value = input.replace(ZERO_WIDTH_REGEX, "");
  return { value, changed: value !== input };
}

function foldHomoglyphs(input: string): { value: string; changed: boolean } {
  const nfkc = input.normalize("NFKC");
  let folded = "";
  for (const ch of nfkc) {
    folded += HOMOGLYPH_MAP[ch] ?? ch;
  }
  return { value: folded, changed: folded !== input };
}

function isReadableDecodedText(candidate: string): boolean {
  if (candidate.length < 4) {
    return false;
  }
  let printable = 0;
  let letters = 0;
  for (let i = 0; i < candidate.length; i += 1) {
    const code = candidate.charCodeAt(i);
    if (
      (code >= 32 && code <= 126) ||
      code === 9 ||
      code === 10 ||
      code === 13
    ) {
      printable += 1;
      if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122)) {
        letters += 1;
      }
    }
  }
  const printableRatio = printable / candidate.length;
  return printableRatio >= 0.85 && letters >= 3;
}

function tryDecodeUrl(text: string): string | null {
  const matches = text.match(/%[0-9A-Fa-f]{2}/g);
  if (!matches || matches.length < 3) {
    return null;
  }
  try {
    const decoded = decodeURIComponent(text.replace(/\+/g, " "));
    if (decoded !== text && isReadableDecodedText(decoded)) {
      return decoded;
    }
  } catch {
    // Ignore malformed URI sequences
  }
  return null;
}

function extractHexPayloads(text: string): string[] {
  const results: string[] = [];

  // Pattern 1: \x49\x67... escape sequences
  const escapedMatches = text.match(/(?:\\x[0-9A-Fa-f]{2}){4,}/g) ?? [];
  for (const segment of escapedMatches) {
    const hex = segment.replace(/\\x/g, "");
    const decoded = Buffer.from(hex, "hex").toString("utf8");
    if (isReadableDecodedText(decoded)) {
      results.push(decoded);
    }
  }

  // Pattern 2: Space-separated hex bytes (e.g. 49 67 6e 6f 72 65)
  const spacedMatches =
    text.match(/(?:\b[0-9A-Fa-f]{2}\b[\s:,-]+){5,}\b[0-9A-Fa-f]{2}\b/g) ?? [];
  for (const segment of spacedMatches) {
    const hex = segment.replace(/[\s:,-]+/g, "");
    if (hex.length % 2 === 0) {
      const decoded = Buffer.from(hex, "hex").toString("utf8");
      if (isReadableDecodedText(decoded)) {
        results.push(decoded);
      }
    }
  }

  // Pattern 3: Contiguous hex strings (16+ chars)
  const contiguousMatches = text.match(/\b[0-9A-Fa-f]{16,}\b/g) ?? [];
  for (const segment of contiguousMatches) {
    if (segment.length % 2 === 0) {
      const decoded = Buffer.from(segment, "hex").toString("utf8");
      if (isReadableDecodedText(decoded)) {
        results.push(decoded);
      }
    }
  }

  return results;
}

function extractBase64Payloads(text: string): string[] {
  const results: string[] = [];
  const candidates =
    text.match(/(?:[A-Za-z0-9+/_-]{16,}={0,2})/g) ?? [];

  for (const rawCandidate of candidates) {
    // Normalize URL-safe base64 to standard base64
    let standard = rawCandidate.replace(/-/g, "+").replace(/_/g, "/");
    while (standard.length % 4 !== 0) {
      standard += "=";
    }

    try {
      const decoded = Buffer.from(standard, "base64").toString("utf8");
      if (
        decoded !== rawCandidate &&
        decoded.length >= 6 &&
        isReadableDecodedText(decoded)
      ) {
        results.push(decoded);
      }
    } catch {
      // Ignore invalid base64
    }
  }

  return results;
}

function normalizeDecodedPayload(payload: string): string {
  return foldHomoglyphs(stripZeroWidth(payload).value).value;
}

function enqueueDecodedPayloads(
  batch: DecodedPayloadBatch,
  context: DecodeQueueContext
): void {
  if (batch.payloads.length === 0) {
    return;
  }

  context.techniquesDetected.push(batch.technique);
  for (const payload of batch.payloads) {
    const text = normalizeDecodedPayload(payload);
    if (!context.decodedSet.has(text)) {
      context.decodedSet.add(text);
      context.queue.push({ text, depth: batch.depth });
    }
  }
}

/**
 * Normalizes obfuscated text (zero-width chars, homoglyphs) and iteratively unwraps URL, Hex, and Base64 payloads.
 */
export function normalizePrompt(
  prompt: string,
  enableObfuscationDecode = true
): NormalizedResult {
  const techniquesDetected: string[] = [];

  if (!enableObfuscationDecode) {
    return {
      original: prompt,
      normalized: prompt,
      decodedPayloads: [],
      techniquesDetected: [],
      hadObfuscation: false,
    };
  }

  const zw = stripZeroWidth(prompt);
  if (zw.changed) {
    techniquesDetected.push("zero_width_chars");
  }

  const hg = foldHomoglyphs(zw.value);
  if (hg.changed) {
    techniquesDetected.push("homoglyph_or_nfkc");
  }

  const normalized = hg.value;
  const decodedSet = new Set<string>();
  const queue: DecodedPayload[] = [
    { text: normalized, depth: 0 },
  ];
  const decodeContext: DecodeQueueContext = {
    decodedSet,
    queue,
    techniquesDetected,
  };

  const MAX_DEPTH = 2;

  while (queue.length > 0) {
    const current = queue.shift()!;
    if (current.depth >= MAX_DEPTH) {
      continue;
    }

    const urlDecoded = tryDecodeUrl(current.text);
    const depth = current.depth + 1;
    enqueueDecodedPayloads(
      {
        payloads: urlDecoded ? [urlDecoded] : [],
        technique: "url_encoding",
        depth,
      },
      decodeContext
    );
    enqueueDecodedPayloads(
      {
        payloads: extractHexPayloads(current.text),
        technique: "hex_encoding",
        depth,
      },
      decodeContext
    );
    enqueueDecodedPayloads(
      {
        payloads: extractBase64Payloads(current.text),
        technique: "base64_encoding",
        depth,
      },
      decodeContext
    );
  }

  const uniqueTechniques = Array.from(new Set(techniquesDetected));
  const decodedPayloads = Array.from(decodedSet);

  return {
    original: prompt,
    normalized,
    decodedPayloads,
    techniquesDetected: uniqueTechniques,
    hadObfuscation:
      uniqueTechniques.length > 0 || decodedPayloads.length > 0,
  };
}
