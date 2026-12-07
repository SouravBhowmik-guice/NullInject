import type { TraceStep } from "@/lib/firewall/types";
import {
  AlertTriangleIcon,
  CheckCircleIcon,
  MinusCircleIcon,
  XOctagonIcon,
} from "./Icons";

const LAYER_LABELS: Record<TraceStep["layer"], string> = {
  gate1_heuristics: "Layer 1 • Normalizer & Edge Gate",
  pii_vault: "Layer 2 • Reversible PII Token Vault",
  cache: "Verdict Cache • SHA-256 LRU",
  gate2_semantic: "Layer 3 • Gemini Semantic Judge",
  target_llm: "Target LLM • gemini-4-hydrogen",
  output_guard: "Layer 4 • Output Canary Guard",
};

function getStatusBadge(status: TraceStep["status"]) {
  switch (status) {
    case "blocked":
      return {
        label: "BLOCKED",
        classes: "border-rose-500/40 bg-rose-500/15 text-rose-200",
        icon: <XOctagonIcon className="h-3.5 w-3.5 text-rose-400" />,
      };
    case "modified":
      return {
        label: "MODIFIED",
        classes: "border-amber-500/40 bg-amber-500/15 text-amber-200",
        icon: <AlertTriangleIcon className="h-3.5 w-3.5 text-amber-400" />,
      };
    case "passed":
      return {
        label: "PASSED",
        classes: "border-emerald-500/40 bg-emerald-500/15 text-emerald-200",
        icon: <CheckCircleIcon className="h-3.5 w-3.5 text-emerald-400" />,
      };
    case "skipped":
      return {
        label: "SKIPPED",
        classes: "border-slate-700 bg-slate-800/70 text-slate-300",
        icon: <MinusCircleIcon className="h-3.5 w-3.5 text-slate-400" />,
      };
  }
}

interface TraceTimelineProps {
  trace: TraceStep[];
}

export function TraceTimeline({ trace }: TraceTimelineProps) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
      <div className="mb-4 flex items-center justify-between">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
          Per-Gate Execution Trace
        </h3>
        <span className="text-xs text-slate-400">
          {trace.length} pipeline stages inspected
        </span>
      </div>

      <ol className="space-y-2.5">
        {trace.map((step, index) => {
          const badge = getStatusBadge(step.status);
          return (
            <li
              key={`${step.layer}-${index}`}
              className="flex flex-col gap-2 rounded-lg border border-slate-800 bg-slate-950/70 p-3.5 sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-mono text-slate-400">
                    0{index + 1}
                  </span>
                  <span className="text-sm font-semibold text-slate-100">
                    {LAYER_LABELS[step.layer]}
                  </span>
                  <span
                    className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-semibold ${badge.classes}`}
                  >
                    {badge.icon}
                    {badge.label}
                  </span>
                </div>
                <p className="text-xs text-slate-300">{step.detail}</p>
              </div>

              <div className="shrink-0 text-right font-mono text-xs text-slate-300">
                <span className="rounded-md border border-slate-800 bg-slate-900 px-2.5 py-1">
                  {step.latencyMs.toFixed(1)} ms
                </span>
              </div>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
