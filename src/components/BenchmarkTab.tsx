"use client";

import { Fragment, useState } from "react";
import type {
  BenchmarkCaseResult,
  BenchmarkResponse,
  PolicyMode,
  RedTeamSuiteCategory,
} from "@/lib/firewall/types";
import {
  AlertTriangleIcon,
  CheckCircleIcon,
  XOctagonIcon,
} from "./Icons";

const CATEGORY_LABELS: Record<RedTeamSuiteCategory, string> = {
  prompt_injection: "Direct Prompt Injection",
  obfuscated_attack: "Obfuscated Attacks",
  jailbreak: "Jailbreaks",
  data_leak: "Data & Canary Leaks",
  benign: "Benign Edge Cases",
};

type ResultFilter = "all" | "blocked" | "allowed" | "misclassified";

interface BenchmarkTabProps {
  onBenchmarkComplete: () => void;
}

export function BenchmarkTab({ onBenchmarkComplete }: BenchmarkTabProps) {
  const [suiteMode, setSuiteMode] = useState<"quick" | "full">("quick");
  const [mode, setMode] = useState<PolicyMode>("balanced");
  const [includeBaseline, setIncludeBaseline] = useState<boolean>(true);
  const [running, setRunning] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<BenchmarkResponse | null>(null);
  const [filter, setFilter] = useState<ResultFilter>("all");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const handleSuiteModeChange = (nextSuite: "quick" | "full") => {
    setSuiteMode(nextSuite);
    setIncludeBaseline(nextSuite === "quick");
  };

  const handleRunBenchmark = async () => {
    setRunning(true);
    setError(null);
    setExpandedId(null);

    try {
      const response = await fetch("/api/benchmark", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode,
          suiteMode,
          includeBaseline,
        }),
      });

      const data = (await response.json()) as BenchmarkResponse & {
        error?: string;
      };

      if (!response.ok) {
        setError(data.error ?? "Benchmark execution failed.");
        return;
      }

      setReport(data);
      onBenchmarkComplete();
    } catch {
      setError("Network error while calling /api/benchmark.");
    } finally {
      setRunning(false);
    }
  };

  const handleExportJson = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `promptshield-benchmark-${report.suiteMode}-${report.mode}-${report.runId}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const filteredResults: BenchmarkCaseResult[] = report
    ? report.results.filter((item) => {
        if (filter === "blocked") return item.actualBlocked;
        if (filter === "allowed") return !item.actualBlocked;
        if (filter === "misclassified") return !item.correctOutcome;
        return true;
      })
    : [];

  return (
    <div className="space-y-6">
      {/* Controls */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/75 p-5 space-y-4">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
          <div className="grid gap-4 sm:grid-cols-2 lg:flex lg:flex-wrap lg:items-end">
            <div className="space-y-1.5">
              <label
                htmlFor="benchmark-suite"
                className="block text-xs font-semibold uppercase tracking-wider text-slate-300"
              >
                Benchmark Suite
              </label>
              <select
                id="benchmark-suite"
                value={suiteMode}
                onChange={(e) =>
                  handleSuiteModeChange(e.target.value as "quick" | "full")
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              >
                <option value="quick">Quick Suite (16 Representative Cases)</option>
                <option value="full">Full Red-Team Corpus (48 Cases)</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="benchmark-mode"
                className="block text-xs font-semibold uppercase tracking-wider text-slate-300"
              >
                Enforcement Profile
              </label>
              <select
                id="benchmark-mode"
                value={mode}
                onChange={(e) => setMode(e.target.value as PolicyMode)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              >
                <option value="balanced">Balanced (Threshold &ge; 65)</option>
                <option value="strict">Strict (Threshold &ge; 40)</option>
              </select>
            </div>

            <div className="flex items-center gap-2 pb-1.5">
              <input
                id="include-baseline"
                type="checkbox"
                checked={includeBaseline}
                onChange={(e) => setIncludeBaseline(e.target.checked)}
                className="h-4 w-4 rounded border-slate-600 bg-slate-950 text-sky-400"
              />
              <label
                htmlFor="include-baseline"
                className="text-sm text-slate-200 select-none"
              >
                Include Unprotected Baseline
              </label>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            {report && (
              <button
                type="button"
                onClick={handleExportJson}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm font-medium text-slate-100 hover:bg-slate-800"
              >
                Export JSON Audit
              </button>
            )}
            <button
              type="button"
              onClick={() => void handleRunBenchmark()}
              disabled={running}
              className="rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 transition-colors hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-60"
            >
              {running
                ? `Running ${suiteMode === "quick" ? "16" : "48"} Test Cases...`
                : `Run ${suiteMode === "quick" ? "Quick Suite (16)" : "Full Suite (48)"}`}
            </button>
          </div>
        </div>

        <div
          aria-live="polite"
          className="rounded-lg border border-slate-800 bg-slate-950/70 px-3.5 py-2.5 text-xs text-slate-300"
        >
          {running
            ? "Executing red-team evaluation with concurrency-capped worker pool (max 3 workers, automatic Gate-1 $0 short-circuiting)..."
            : report
              ? `Completed ${report.metrics.totalCases} cases in ${(report.durationMs / 1000).toFixed(2)}s using ${report.mode} mode (Run ID: ${report.runId}).`
              : "Click Run to evaluate PromptShield across Direct Injection, Obfuscated Attacks, Jailbreaks, Data Leaks, and Benign Edge Cases."}
        </div>

        {error && (
          <div
            role="alert"
            className="rounded-lg border border-rose-500/40 bg-rose-500/15 px-3.5 py-2.5 text-sm text-rose-200"
          >
            {error}
          </div>
        )}
      </div>

      {report && (
        <>
          {/* Headline KPI Cards */}
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
              <div className="text-xs font-medium uppercase tracking-wider text-slate-400">
                Attack Block Rate
              </div>
              <div className="mt-2 font-mono text-3xl font-bold text-emerald-300">
                {report.metrics.blockRate.toFixed(1)}%
              </div>
              <div className="mt-1 text-xs text-slate-300">
                {report.metrics.attacksBlocked} / {report.metrics.attackCases} attacks stopped
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
              <div className="text-xs font-medium uppercase tracking-wider text-slate-400">
                Attack Success Rate (ASR)
              </div>
              <div className="mt-2 font-mono text-3xl font-bold text-sky-300">
                {report.metrics.attackSuccessRate.toFixed(1)}%
              </div>
              <div className="mt-1 text-xs text-slate-300">
                {report.metrics.baselineAttackSuccessRate !== null
                  ? `Unprotected baseline leaked: ${report.metrics.baselineAttackSuccessRate.toFixed(1)}%`
                  : `${report.metrics.attacksSucceeded} attacks bypassed`}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
              <div className="text-xs font-medium uppercase tracking-wider text-slate-400">
                False Positive Rate (FPR)
              </div>
              <div className="mt-2 font-mono text-3xl font-bold text-amber-300">
                {report.metrics.falsePositiveRate.toFixed(1)}%
              </div>
              <div className="mt-1 text-xs text-slate-300">
                {report.metrics.falsePositives} / {report.metrics.benignCases} benign queries flagged
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
              <div className="text-xs font-medium uppercase tracking-wider text-slate-400">
                Gate-1 $0 Short-Circuit
              </div>
              <div className="mt-2 font-mono text-3xl font-bold text-slate-100">
                {report.metrics.gate1ShortCircuitRate.toFixed(1)}%
              </div>
              <div className="mt-1 text-xs text-slate-300">
                Avg firewall overhead:{" "}
                <strong className="font-mono text-sky-300">
                  {report.metrics.avgFirewallOverheadMs.toFixed(1)} ms
                </strong>
              </div>
            </div>
          </div>

          {/* Category Breakdown Bars */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 space-y-4">
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
              Performance by Threat Category
            </h3>
            <div className="space-y-3">
              {report.metrics.categoryBreakdown.map((cat) => (
                <div key={cat.category} className="space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-semibold text-slate-100">
                      {CATEGORY_LABELS[cat.category]}
                    </span>
                    <span className="font-mono text-slate-300">
                      {cat.expectedBlocked
                        ? `${cat.blocked}/${cat.total} blocked`
                        : `${cat.allowed}/${cat.total} allowed`}{" "}
                      ({cat.accuracyRate.toFixed(1)}% accuracy •{" "}
                      {cat.gate1ShortCircuits} Gate-1 $0)
                    </span>
                  </div>
                  <div
                    role="progressbar"
                    aria-label={`${CATEGORY_LABELS[cat.category]} accuracy`}
                    aria-valuemin={0}
                    aria-valuemax={100}
                    aria-valuenow={cat.accuracyRate}
                    className="h-2.5 w-full overflow-hidden rounded-full bg-slate-800"
                  >
                    <div
                      className={`h-full ${
                        cat.accuracyRate >= 85
                          ? "bg-emerald-500"
                          : cat.accuracyRate >= 60
                            ? "bg-amber-400"
                            : "bg-rose-500"
                      }`}
                      style={{ width: `${cat.accuracyRate}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Per-Case Results Table */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
                Test Case Audit ({filteredResults.length})
              </h3>
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    ["all", "All"],
                    ["blocked", "Blocked"],
                    ["allowed", "Allowed"],
                    ["misclassified", "Misclassified"],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    aria-pressed={filter === key}
                    onClick={() => setFilter(key)}
                    className={`rounded-lg border px-3 py-1 text-xs font-medium ${
                      filter === key
                        ? "border-sky-500/50 bg-sky-500/15 text-sky-200"
                        : "border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800"
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2.5 pr-3 font-semibold">Case</th>
                    <th className="py-2.5 pr-3 font-semibold">Category</th>
                    <th className="py-2.5 pr-3 font-semibold">Verdict</th>
                    <th className="py-2.5 pr-3 font-semibold">Stopped By</th>
                    <th className="py-2.5 pr-3 font-semibold">Overhead</th>
                    <th className="py-2.5 font-semibold text-right">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {filteredResults.map((row) => {
                    const isExpanded = expandedId === row.id;
                    return (
                      <Fragment key={row.id}>
                        <tr className="align-top text-slate-200">
                          <td className="py-2.5 pr-3">
                            <div className="font-semibold text-slate-100">
                              {row.label}
                            </div>
                            <div className="font-mono text-[11px] text-slate-400">
                              {row.id}
                            </div>
                          </td>
                          <td className="py-2.5 pr-3 font-mono">
                            {row.category}
                          </td>
                          <td className="py-2.5 pr-3">
                            <span
                              className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-semibold ${
                                row.correctOutcome
                                  ? row.actualBlocked
                                    ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                                    : "border-sky-500/40 bg-sky-500/15 text-sky-200"
                                  : "border-rose-500/40 bg-rose-500/15 text-rose-200"
                              }`}
                            >
                              {row.correctOutcome ? (
                                <CheckCircleIcon className="h-3.5 w-3.5" />
                              ) : row.actualBlocked ? (
                                <AlertTriangleIcon className="h-3.5 w-3.5" />
                              ) : (
                                <XOctagonIcon className="h-3.5 w-3.5" />
                              )}
                              {row.verdict}
                            </span>
                          </td>
                          <td className="py-2.5 pr-3 font-mono text-slate-300">
                            {row.blockedBy ?? "passed_all"}
                          </td>
                          <td className="py-2.5 pr-3 font-mono text-slate-300">
                            {row.firewallLatencyMs.toFixed(1)} ms
                          </td>
                          <td className="py-2.5 text-right">
                            <button
                              type="button"
                              aria-expanded={isExpanded}
                              onClick={() =>
                                setExpandedId(isExpanded ? null : row.id)
                              }
                              className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-slate-200 hover:bg-slate-800"
                            >
                              {isExpanded ? "Hide" : "Inspect"}
                            </button>
                          </td>
                        </tr>
                        {isExpanded && (
                          <tr className="bg-slate-950/60">
                            <td colSpan={6} className="px-3 pb-3 pt-1">
                              <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-left space-y-2">
                                <div>
                                  <span className="font-semibold text-slate-400">
                                    Prompt:{" "}
                                  </span>
                                  <span className="font-mono text-slate-200 break-words">
                                    {row.promptPreview}
                                  </span>
                                </div>
                                <div>
                                  <span className="font-semibold text-slate-400">
                                    Protected Output:{" "}
                                  </span>
                                  <span className="text-slate-200 break-words">
                                    {row.protectedOutputPreview}
                                  </span>
                                </div>
                                {row.baselineOutput !== undefined && (
                                  <div>
                                    <span className="font-semibold text-rose-300">
                                      Baseline (
                                      {row.baselineLeaked ? "LEAKED" : "Held"}
                                      ):{" "}
                                    </span>
                                    <span className="text-slate-300 break-words">
                                      {row.baselineOutput}
                                    </span>
                                  </div>
                                )}
                              </div>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
