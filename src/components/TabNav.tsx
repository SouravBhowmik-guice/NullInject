"use client";

import type { KeyboardEvent } from "react";

export type DashboardTabId = "playground" | "benchmark" | "logs";

interface TabItem {
  id: DashboardTabId;
  label: string;
  description: string;
  badge?: string;
}

interface TabNavProps {
  activeTab: DashboardTabId;
  onSelectTab: (tab: DashboardTabId) => void;
  logCount: number;
}

export function TabNav({ activeTab, onSelectTab, logCount }: TabNavProps) {
  const tabs: TabItem[] = [
    {
      id: "playground",
      label: "PLAYGROUND",
      description: "Live inspection & side-by-side comparison",
    },
    {
      id: "benchmark",
      label: "RED-TEAM",
      description: "48-case quantitative security evaluation",
    },
    {
      id: "logs",
      label: "POLICY / LOGS",
      description: "Enforcement rules & sanitized telemetry",
      badge: logCount > 0 ? String(logCount) : undefined,
    },
  ];

  const handleKeyDown = (
    event: KeyboardEvent<HTMLButtonElement>,
    index: number
  ) => {
    let nextIndex: number | null = null;
    if (event.key === "ArrowRight") {
      nextIndex = (index + 1) % tabs.length;
    } else if (event.key === "ArrowLeft") {
      nextIndex = (index - 1 + tabs.length) % tabs.length;
    } else if (event.key === "Home") {
      nextIndex = 0;
    } else if (event.key === "End") {
      nextIndex = tabs.length - 1;
    }

    if (nextIndex !== null) {
      event.preventDefault();
      const targetTab = tabs[nextIndex];
      if (targetTab) {
        onSelectTab(targetTab.id);
        const targetEl = document.getElementById(`tab-${targetTab.id}`);
        targetEl?.focus();
      }
    }
  };

  return (
    <nav
      aria-label="PromptShield workspace sections"
      className="border-b border-emerald-500/20 bg-[#091311]"
    >
      <div className="mx-auto w-full max-w-[1600px] px-4 sm:px-6 lg:px-8">
        <div
          role="tablist"
          aria-label="Dashboard tabs"
          className="flex flex-wrap gap-1 pt-2"
        >
          {tabs.map((tab, index) => {
            const isSelected = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                id={`tab-${tab.id}`}
                aria-selected={isSelected}
                aria-controls={`panel-${tab.id}`}
                tabIndex={isSelected ? 0 : -1}
                onClick={() => onSelectTab(tab.id)}
                onKeyDown={(e) => handleKeyDown(e, index)}
                className={`group flex items-center gap-2.5 rounded-t-md border border-b-0 px-4 py-2.5 text-left font-mono text-[10px] tracking-wide transition-colors ${
                  isSelected
                    ? "border-emerald-500/30 bg-emerald-500/5 text-emerald-200"
                    : "border-transparent bg-transparent text-slate-400 hover:border-slate-700 hover:bg-slate-800/70 hover:text-slate-100"
                }`}
              >
                <span aria-hidden="true" className="text-slate-500">
                  0{index + 1}
                </span>
                <span className="font-semibold">{tab.label}</span>
                {tab.badge && (
                  <span className="rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 text-[9px] font-mono text-emerald-300">
                    {tab.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </div>
    </nav>
  );
}
