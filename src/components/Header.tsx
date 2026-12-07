import type { FirewallPolicy } from "@/lib/firewall/types";
import { LockIcon } from "./Icons";

interface HeaderProps {
  policy: FirewallPolicy;
  geminiConfigured: boolean | null;
  storageBackend: "firestore" | "memory" | null;
}

export function Header({
  policy,
  geminiConfigured,
  storageBackend,
}: HeaderProps) {
  const isStrict = policy.mode === "strict";

  return (
    <header className="border-b border-emerald-500/20 bg-[#07100f]/95 backdrop-blur">
      <div className="mx-auto flex w-full max-w-[1600px] flex-col gap-3 px-4 py-3 sm:px-6 lg:flex-row lg:items-center lg:justify-between lg:px-8">
        <div className="flex items-center gap-3.5">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-emerald-500/30 bg-emerald-500/5 font-mono text-xs font-bold text-emerald-300">
            PS
          </div>
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="font-mono text-base font-semibold tracking-tight text-slate-50">
                promptshield<span className="text-emerald-300">/console</span>
              </h1>
              <span className="rounded border border-emerald-500/30 bg-emerald-500/5 px-2 py-0.5 font-mono text-[9px] font-medium uppercase tracking-wider text-emerald-300">
                Security gateway
              </span>
            </div>
            <p className="mt-1 font-mono text-[10px] text-slate-400">
              Defense pipeline / prompt injection · jailbreak · PII
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-[10px]">
          <span
            className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1.5 font-mono font-medium ${
              isStrict
                ? "border-amber-500/40 bg-amber-500/10 text-amber-200"
                : "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
            }`}
          >
            <LockIcon className="h-3.5 w-3.5" />
            Policy: {isStrict ? "Strict (>=40)" : "Balanced (>=65)"}
          </span>

          <span className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-slate-200">
            <span
              className={`h-2 w-2 rounded-full ${
                geminiConfigured === false ? "bg-amber-400" : "bg-emerald-400"
              }`}
              aria-hidden="true"
            />
            {geminiConfigured === false
              ? "Gate-1 Mode (Add GEMINI_API_KEY)"
              : "gemini-3.5-flash-lite + gemini-4-hydrogen"}
          </span>

          <span className="inline-flex items-center rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-slate-300">
            Store: {storageBackend === "firestore" ? "Firestore" : "In-Memory"}
          </span>
        </div>
      </div>
    </header>
  );
}
