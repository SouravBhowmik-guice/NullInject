import { cert, getApps, initializeApp } from "firebase-admin/app";
import { getFirestore, type Firestore } from "firebase-admin/firestore";
import { LIMITS } from "../config";
import type {
  BenchmarkResponse,
  PublicThreatLogEntry,
  ThreatLogEntry,
} from "../firewall/types";

const LOG_COLLECTION = "promptshield_logs";
const BENCHMARK_COLLECTION = "promptshield_benchmarks";

const globalForStore = globalThis as typeof globalThis & {
  __nullInjectMemoryLogs?: ThreatLogEntry[];
  __nullInjectMemoryBenchmarks?: BenchmarkResponse[];
  __nullInjectFirestore?: Firestore | null;
  __nullInjectFirestoreInitAttempted?: boolean;
};

function getMemoryLogs(): ThreatLogEntry[] {
  if (!globalForStore.__nullInjectMemoryLogs) {
    globalForStore.__nullInjectMemoryLogs = [];
  }
  return globalForStore.__nullInjectMemoryLogs;
}

function getMemoryBenchmarks(): BenchmarkResponse[] {
  if (!globalForStore.__nullInjectMemoryBenchmarks) {
    globalForStore.__nullInjectMemoryBenchmarks = [];
  }
  return globalForStore.__nullInjectMemoryBenchmarks;
}

/**
 * Checks whether Firebase Admin credentials are configured in the server environment.
 */
export function isFirestoreConfigured(): boolean {
  const projectId = process.env.FIREBASE_PROJECT_ID?.trim();
  const clientEmail = process.env.FIREBASE_CLIENT_EMAIL?.trim();
  const privateKey = process.env.FIREBASE_PRIVATE_KEY?.trim();
  return Boolean(projectId && clientEmail && privateKey);
}

function getFirestoreInstance(): Firestore | null {
  if (globalForStore.__nullInjectFirestoreInitAttempted) {
    return globalForStore.__nullInjectFirestore ?? null;
  }
  globalForStore.__nullInjectFirestoreInitAttempted = true;

  if (!isFirestoreConfigured()) {
    globalForStore.__nullInjectFirestore = null;
    return null;
  }

  try {
    const projectId = process.env.FIREBASE_PROJECT_ID!.trim();
    const clientEmail = process.env.FIREBASE_CLIENT_EMAIL!.trim();
    const privateKey = process.env.FIREBASE_PRIVATE_KEY!.trim().replace(
      /\\n/g,
      "\n"
    );

    const app =
      getApps().length > 0
        ? getApps()[0]
        : initializeApp({
            credential: cert({ projectId, clientEmail, privateKey }),
          });

    const db = getFirestore(app);
    globalForStore.__nullInjectFirestore = db;
    return db;
  } catch {
    globalForStore.__nullInjectFirestore = null;
    return null;
  }
}

/**
 * Persists a sanitized firewall inspection record (zero raw PII) to Firestore or RAM ring buffer.
 */
export async function recordThreatLog(entry: ThreatLogEntry): Promise<void> {
  const memoryLogs = getMemoryLogs();
  memoryLogs.unshift(entry);
  if (memoryLogs.length > LIMITS.MAX_LOG_ENTRIES) {
    memoryLogs.length = LIMITS.MAX_LOG_ENTRIES;
  }

  const db = getFirestoreInstance();
  if (!db) {
    return;
  }

  try {
    await db.collection(LOG_COLLECTION).doc(entry.requestId).set(entry);
  } catch {
    // Graceful degradation: in-memory log remains authoritative if Firestore fails
  }
}

/**
 * Persists a benchmark summary record to Firestore or RAM store.
 */
export async function recordBenchmarkRun(
  run: BenchmarkResponse
): Promise<void> {
  const memoryRuns = getMemoryBenchmarks();
  memoryRuns.unshift(run);
  if (memoryRuns.length > 10) {
    memoryRuns.length = 10;
  }

  const db = getFirestoreInstance();
  if (!db) {
    return;
  }

  try {
    await db.collection(BENCHMARK_COLLECTION).doc(run.runId).set({
      runId: run.runId,
      timestamp: run.timestamp,
      mode: run.mode,
      suiteMode: run.suiteMode,
      includeBaseline: run.includeBaseline,
      durationMs: run.durationMs,
      metrics: run.metrics,
    });
  } catch {
    // Non-fatal fallback
  }
}

export interface LogsFetchResult {
  backend: "firestore" | "memory";
  logs: PublicThreatLogEntry[];
  stats: {
    totalRequests: number;
    blockedCount: number;
    sanitizedCount: number;
    allowedCount: number;
    gate1ShortCircuits: number;
  };
}

export function toPublicThreatLog(
  entry: ThreatLogEntry
): PublicThreatLogEntry {
  return {
    requestId: entry.requestId,
    timestamp: entry.timestamp,
    verdict: entry.verdict,
    category: entry.category,
    riskScore: entry.riskScore,
    blockedBy: entry.blockedBy,
    piiRedactedCount: entry.piiRedactedCount,
    totalFirewallLatencyMs: entry.totalFirewallLatencyMs,
    shortCircuitedAtGate1: entry.shortCircuitedAtGate1,
    mode: entry.mode,
  };
}

function computeLogStats(
  logs: PublicThreatLogEntry[]
): LogsFetchResult["stats"] {
  let blockedCount = 0;
  let sanitizedCount = 0;
  let allowedCount = 0;
  let gate1ShortCircuits = 0;

  for (const item of logs) {
    if (item.verdict === "BLOCK") blockedCount += 1;
    else if (item.verdict === "SANITIZED") sanitizedCount += 1;
    else allowedCount += 1;
    if (item.shortCircuitedAtGate1) gate1ShortCircuits += 1;
  }

  return {
    totalRequests: logs.length,
    blockedCount,
    sanitizedCount,
    allowedCount,
    gate1ShortCircuits,
  };
}

/**
 * Returns up to the latest 50 metadata-only threat inspection logs.
 */
export async function getRecentThreatLogs(): Promise<LogsFetchResult> {
  const db = getFirestoreInstance();
  if (db) {
    try {
      const snapshot = await db
        .collection(LOG_COLLECTION)
        .orderBy("timestamp", "desc")
        .limit(LIMITS.MAX_LOG_ENTRIES)
        .select(
          "requestId",
          "timestamp",
          "verdict",
          "category",
          "riskScore",
          "blockedBy",
          "piiRedactedCount",
          "totalFirewallLatencyMs",
          "shortCircuitedAtGate1",
          "mode"
        )
        .get();

      const logs = snapshot.docs.map((doc) =>
        toPublicThreatLog(doc.data() as ThreatLogEntry)
      );
      if (logs.length > 0) {
        return {
          backend: "firestore",
          logs,
          stats: computeLogStats(logs),
        };
      }
      const memoryLogs = getMemoryLogs()
        .slice(0, LIMITS.MAX_LOG_ENTRIES)
        .map(toPublicThreatLog);
      return {
        backend: "firestore",
        logs: memoryLogs,
        stats: computeLogStats(memoryLogs),
      };
    } catch {
      // Fallback to RAM store below
    }
  }

  const logs = getMemoryLogs()
    .slice(0, LIMITS.MAX_LOG_ENTRIES)
    .map(toPublicThreatLog);
  return {
    backend: "memory",
    logs,
    stats: computeLogStats(logs),
  };
}
