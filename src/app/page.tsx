"use client";

import { useCallback, useEffect, useState } from "react";
import { BenchmarkTab } from "@/components/BenchmarkTab";
import { Header } from "@/components/Header";
import {
  LogsPolicyTab,
  type LogsApiResponse,
} from "@/components/LogsPolicyTab";
import { PlaygroundTab } from "@/components/PlaygroundTab";
import { type DashboardTabId, TabNav } from "@/components/TabNav";
import { DEFAULT_POLICY } from "@/lib/config";
import type { FirewallPolicy } from "@/lib/firewall/types";

export default function HomePage() {
  const [activeTab, setActiveTab] = useState<DashboardTabId>("playground");
  const [policy, setPolicy] = useState<FirewallPolicy>(DEFAULT_POLICY);
  const [logsData, setLogsData] = useState<LogsApiResponse | null>(null);
  const [loadingLogs, setLoadingLogs] = useState<boolean>(false);

  const fetchLogs = useCallback(async () => {
    setLoadingLogs(true);
    try {
      const res = await fetch("/api/logs", { cache: "no-store" });
      if (res.ok) {
        const data = (await res.json()) as LogsApiResponse;
        setLogsData(data);
      }
    } catch {
      // Ignore transient telemetry fetch errors
    } finally {
      setLoadingLogs(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    fetch("/api/logs", { cache: "no-store" })
      .then((res) => (res.ok ? (res.json() as Promise<LogsApiResponse>) : null))
      .then((data) => {
        if (active && data) {
          setLogsData(data);
        }
      })
      .catch(() => {
        // Ignore initial telemetry fetch error
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <div className="terminalTheme flex min-h-screen flex-col">
      <Header
        policy={policy}
        geminiConfigured={logsData?.geminiConfigured ?? null}
        storageBackend={logsData?.backend ?? null}
      />

      <TabNav
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        logCount={logsData?.logs.length ?? 0}
      />

      <main
        id="main-content"
        tabIndex={-1}
        className="w-full flex-1 px-4 py-6 sm:px-6 lg:px-8"
      >
        <div className="mx-auto mb-5 flex w-full max-w-[1600px] flex-wrap items-end justify-between gap-3 border-b border-emerald-500/20 pb-4">
          <div>
            <p className="font-mono text-xs text-emerald-300">
              PS <span className="text-slate-500">~/workspace $</span>{" "}
              <span className="text-slate-200">
                {activeTab === "playground"
                  ? "firewall inspect"
                  : activeTab === "benchmark"
                    ? "redteam benchmark"
                    : "policy threat-log"}
              </span>
            </p>
            <h2 className="mt-2 font-mono text-lg font-semibold tracking-tight text-slate-50">
              {activeTab === "playground"
                ? "Prompt inspection"
                : activeTab === "benchmark"
                  ? "Red-team benchmark"
                  : "Policy & threat log"}
            </h2>
          </div>
          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
            Policy / {policy.mode}
          </span>
        </div>

        <section
          role="tabpanel"
          id="panel-playground"
          aria-labelledby="tab-playground"
          hidden={activeTab !== "playground"}
        >
          <PlaygroundTab
            policy={policy}
            onInspectionComplete={() => void fetchLogs()}
            onOpenPolicyTab={() => setActiveTab("logs")}
          />
        </section>

        <section
          role="tabpanel"
          id="panel-benchmark"
          aria-labelledby="tab-benchmark"
          hidden={activeTab !== "benchmark"}
        >
          <BenchmarkTab onBenchmarkComplete={() => void fetchLogs()} />
        </section>

        <section
          role="tabpanel"
          id="panel-logs"
          aria-labelledby="tab-logs"
          hidden={activeTab !== "logs"}
        >
          <LogsPolicyTab
            policy={policy}
            onChangePolicy={setPolicy}
            logsData={logsData}
            loadingLogs={loadingLogs}
            onRefreshLogs={() => void fetchLogs()}
          />
        </section>
      </main>

      <footer className="border-t border-emerald-500/20 bg-slate-950/70 py-4 text-center text-xs text-slate-400">
        <div className="mx-auto w-full max-w-[1600px] px-4 sm:px-6 lg:px-8">
          PromptShield • Defense-in-Depth LLM Security Firewall &amp; Red-Team Suite • Built with Next.js, TypeScript, Zod, Vitest &amp; Google GenAI
        </div>
      </footer>
    </div>
  );
}
