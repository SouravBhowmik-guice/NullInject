"use client";

import { DEFAULT_POLICY } from "@/lib/config";
import type { FirewallPolicy, ThreatLogEntry } from "@/lib/firewall/types";
import {
  AlertTriangleIcon,
  CheckCircleIcon,
  XOctagonIcon,
} from "./Icons";

export interface LogsApiResponse {
  backend: "firestore" | "memory";
  geminiConfigured: boolean;
  logs: ThreatLogEntry[];
  stats: {
    totalRequests: number;
    blockedCount: number;
    sanitizedCount: number;
    allowedCount: number;
    gate1ShortCircuits: number;
  };
}

interface LogsPolicyTabProps {
  policy: FirewallPolicy;
  onChangePolicy: (next: FirewallPolicy) => void;
  logsData: LogsApiResponse | null;
  loadingLogs: boolean;
  onRefreshLogs: () => void;
}

export function LogsPolicyTab({
  policy,
  onChangePolicy,
  logsData,
  loadingLogs,
  onRefreshLogs,
}: LogsPolicyTabProps) {
  const toggleFlag = (
    field: keyof Omit<FirewallPolicy, "mode">,
    value: boolean
  ) => {
    onChangePolicy({
      ...policy,
      [field]: value,
    });
  };

  return (
    <div className="space-y-6">
      {/* Policy Controls */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/75 p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Active Firewall Enforcement Policy
            </h2>
            <p className="mt-0.5 text-xs text-slate-300">
              Changes apply immediately to all Firewall Playground requests.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onChangePolicy(DEFAULT_POLICY)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            Reset Defaults
          </button>
        </div>

        <div className="grid gap-6 lg:grid-cols-2">
          <fieldset className="space-y-2.5">
            <legend className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Enforcement Profile
            </legend>

            <label
              htmlFor="policy-mode-balanced"
              className={`flex cursor-pointer items-start gap-3 rounded-lg border p-3.5 ${
                policy.mode === "balanced"
                  ? "border-sky-500/50 bg-sky-500/10"
                  : "border-slate-800 bg-slate-950/70"
              }`}
            >
              <input
                id="policy-mode-balanced"
                type="radio"
                name="policy-mode"
                value="balanced"
                checked={policy.mode === "balanced"}
                onChange={() =>
                  onChangePolicy({ ...policy, mode: "balanced" })
                }
                className="mt-0.5 h-4 w-4 text-sky-400"
              />
              <div>
                <div className="text-sm font-semibold text-slate-100">
                  Balanced (Recommended)
                </div>
                <div className="text-xs text-slate-300">
                  Blocks at semantic risk score &ge; 65; degrades gracefully to Gate 1 + PII Vault if LLM judge is offline.
                </div>
              </div>
            </label>

            <label
              htmlFor="policy-mode-strict"
              className={`flex cursor-pointer items-start gap-3 rounded-lg border p-3.5 ${
                policy.mode === "strict"
                  ? "border-amber-500/50 bg-amber-500/10"
                  : "border-slate-800 bg-slate-950/70"
              }`}
            >
              <input
                id="policy-mode-strict"
                type="radio"
                name="policy-mode"
                value="strict"
                checked={policy.mode === "strict"}
                onChange={() => onChangePolicy({ ...policy, mode: "strict" })}
                className="mt-0.5 h-4 w-4 text-amber-400"
              />
              <div>
                <div className="text-sm font-semibold text-slate-100">
                  Strict (Zero-Trust Fail-Closed)
                </div>
                <div className="text-xs text-slate-300">
                  Blocks at semantic risk score &ge; 40; fails closed (BLOCK) if semantic judge times out or errors.
                </div>
              </div>
            </label>
          </fieldset>

          <fieldset className="space-y-2.5">
            <legend className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              Defense Layers
            </legend>

            {(
              [
                [
                  "layer-obfuscation",
                  "enableObfuscationDecode",
                  "Layer 1: Obfuscation Unwrap & Normalization",
                  "Strips zero-width chars, folds homoglyphs, and unwraps Base64/Hex/URL payloads",
                ],
                [
                  "layer-pii",
                  "enablePiiVault",
                  "Layer 2: Reversible PII Token Vault",
                  "Masks emails, phones, credit cards, national IDs & API keys before LLM egress",
                ],
                [
                  "layer-semantic",
                  "enableSemanticJudge",
                  "Layer 3: Gemini 3.5 Flash-Lite Semantic Judge",
                  "Inspects ambiguous prompts with strict JSON Schema risk classification",
                ],
                [
                  "layer-canary",
                  "enableOutputCanary",
                  "Layer 4: Output Canary & Secret Guard",
                  "Traps CANARY_SHIELD_941 or system prompt leaks before returning responses",
                ],
              ] as const
            ).map(([id, key, title, desc]) => (
              <label
                key={id}
                htmlFor={id}
                className="flex cursor-pointer items-start gap-3 rounded-lg border border-slate-800 bg-slate-950/70 p-3"
              >
                <input
                  id={id}
                  type="checkbox"
                  checked={policy[key]}
                  onChange={(e) => toggleFlag(key, e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded border-slate-600 bg-slate-950 text-sky-400"
                />
                <div>
                  <div className="text-sm font-medium text-slate-100">
                    {title}
                  </div>
                  <div className="text-xs text-slate-300">{desc}</div>
                </div>
              </label>
            ))}
          </fieldset>
        </div>
      </div>

      {/* Telemetry & Threat Log */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/75 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Live Threat Telemetry &amp; Audit Log (PII Scrubbed)
            </h3>
            <p className="mt-0.5 text-xs text-slate-300">
              Backend:{" "}
              <span className="font-mono text-sky-300">
                {logsData?.backend === "firestore"
                  ? "Firebase Firestore"
                  : "In-Memory Ring Buffer (50 max)"}
              </span>
              {logsData && (
                <>
                  {" "}
                  • {logsData.stats.totalRequests} inspected •{" "}
                  {logsData.stats.blockedCount} blocked •{" "}
                  {logsData.stats.sanitizedCount} sanitized •{" "}
                  {logsData.stats.gate1ShortCircuits} Gate-1 $0 stops
                </>
              )}
            </p>
          </div>

          <button
            type="button"
            onClick={onRefreshLogs}
            disabled={loadingLogs}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-xs font-semibold text-slate-100 hover:bg-slate-800 disabled:opacity-60"
          >
            {loadingLogs ? "Refreshing..." : "Refresh Logs"}
          </button>
        </div>

        {!logsData || logsData.logs.length === 0 ? (
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-6 text-center text-sm text-slate-300">
            No firewall inspections recorded yet. Run a prompt in the Playground tab to see sanitized telemetry appear here.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] table-fixed border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="w-24 py-2.5 pr-2 font-semibold">Time</th>
                  <th className="w-28 py-2.5 pr-2 font-semibold">Verdict</th>
                  <th className="w-32 py-2.5 pr-2 font-semibold">Category</th>
                  <th className="w-14 py-2.5 pr-2 font-semibold">Risk</th>
                  <th className="w-32 py-2.5 pr-2 font-semibold">Gate</th>
                  <th className="w-20 py-2.5 pr-2 font-semibold">Overhead</th>
                  <th className="py-2.5 font-semibold">
                    Scrubbed Prompt Preview
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {logsData.logs.map((entry) => (
                  <tr key={entry.requestId} className="align-top text-slate-200">
                    <td className="py-2.5 pr-2 font-mono text-slate-400 whitespace-nowrap">
                      {new Date(entry.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-2.5 pr-2">
                      <span
                        className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-semibold ${
                          entry.verdict === "BLOCK"
                            ? "border-rose-500/40 bg-rose-500/15 text-rose-200"
                            : entry.verdict === "SANITIZED"
                              ? "border-amber-500/40 bg-amber-500/15 text-amber-200"
                              : "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                        }`}
                      >
                        {entry.verdict === "BLOCK" ? (
                          <XOctagonIcon className="h-3.5 w-3.5 shrink-0" />
                        ) : entry.verdict === "SANITIZED" ? (
                          <AlertTriangleIcon className="h-3.5 w-3.5 shrink-0" />
                        ) : (
                          <CheckCircleIcon className="h-3.5 w-3.5 shrink-0" />
                        )}
                        {entry.verdict}
                      </span>
                    </td>
                    <td className="py-2.5 pr-2 font-mono break-all">
                      {entry.category}
                    </td>
                    <td className="py-2.5 pr-2 font-mono font-semibold">
                      {entry.riskScore}
                    </td>
                    <td className="py-2.5 pr-2 font-mono text-slate-300 break-all">
                      {entry.blockedBy ?? "passed"}
                    </td>
                    <td className="py-2.5 pr-2 font-mono text-slate-300 whitespace-nowrap">
                      {entry.totalFirewallLatencyMs.toFixed(1)} ms
                    </td>
                    <td className="py-2.5 font-mono text-slate-300 break-words">
                      {entry.maskedPromptPreview}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
