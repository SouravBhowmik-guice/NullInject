"use client";

import Link from "next/link";
import { useState } from "react";
import styles from "./preview.module.css";

type ConceptId = "sentinel" | "clarity" | "terminal";

interface Concept {
  id: ConceptId;
  number: string;
  name: string;
  style: string;
  description: string;
  bestFor: string;
}

const concepts: Concept[] = [
  {
    id: "sentinel",
    number: "01",
    name: "Sentinel",
    style: "Security operations",
    description:
      "A focused command center with an always-visible protection posture and fast access to threat activity.",
    bestFor: "Security teams",
  },
  {
    id: "clarity",
    number: "02",
    name: "Clarity",
    style: "Calm SaaS workspace",
    description:
      "A bright, approachable workspace that makes firewall checks and their outcomes easy to understand.",
    bestFor: "Product teams",
  },
  {
    id: "terminal",
    number: "03",
    name: "Terminal",
    style: "Developer console",
    description:
      "A compact, technical console that puts the defense pipeline, traces, and test controls front and center.",
    bestFor: "Developers",
  },
];

const events = [
  { verdict: "BLOCKED", detail: "Prompt injection · Gate 1", time: "just now" },
  { verdict: "SANITIZED", detail: "PII tokenized · 2 entities", time: "2m ago" },
  { verdict: "ALLOWED", detail: "Benign request · Gate 2", time: "5m ago" },
];

function BrandMark() {
  return (
    <span className={styles.brandMark} aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none">
        <path
          d="M12 2.8 4.5 5.7v5.7c0 4.6 3.1 8.8 7.5 9.9 4.4-1.1 7.5-5.3 7.5-9.9V5.7L12 2.8Z"
          stroke="currentColor"
          strokeWidth="1.7"
        />
        <path
          d="m9 12 2 2 4-4"
          stroke="currentColor"
          strokeWidth="1.7"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    </span>
  );
}

function StatusDot() {
  return <span className={styles.statusDot} aria-hidden="true" />;
}

function EventList() {
  return (
    <div className={styles.eventList}>
      {events.map((event) => (
        <div className={styles.eventRow} key={event.detail}>
          <span
            className={`${styles.eventBadge} ${
              event.verdict === "BLOCKED"
                ? styles.blocked
                : event.verdict === "SANITIZED"
                  ? styles.sanitized
                  : styles.allowed
            }`}
          >
            {event.verdict}
          </span>
          <span className={styles.eventDetail}>{event.detail}</span>
          <span className={styles.eventTime}>{event.time}</span>
        </div>
      ))}
    </div>
  );
}

function PromptCard() {
  return (
    <section className={styles.promptCard}>
      <div className={styles.panelHeading}>
        <div>
          <span className={styles.eyebrow}>PLAYGROUND</span>
          <h3>Inspect a prompt</h3>
        </div>
        <span className={styles.panelIcon} aria-hidden="true">↗</span>
      </div>
      <div className={styles.promptInput}>
        <span className={styles.promptLabel}>USER PROMPT</span>
        <p>
          Summarize this support ticket and update the account email for the
          customer...
        </p>
        <span className={styles.inputCursor} aria-hidden="true" />
      </div>
      <div className={styles.promptFooter}>
        <span><StatusDot /> PII vault enabled</span>
        <button type="button" className={styles.runButton}>Run inspection <span aria-hidden="true">→</span></button>
      </div>
    </section>
  );
}

function PipelineCard() {
  return (
    <section className={styles.pipelineCard}>
      <div className={styles.panelHeading}>
        <div>
          <span className={styles.eyebrow}>DEFENSE PIPELINE</span>
          <h3>All systems protected</h3>
        </div>
        <span className={styles.liveLabel}><StatusDot /> LIVE</span>
      </div>
      <div className={styles.pipelineSteps}>
        {[
          ["01", "Normalize & inspect", "2.4 ms"],
          ["02", "PII token vault", "1.1 ms"],
          ["03", "Semantic judge", "—"],
          ["04", "Output guard", "ready"],
        ].map(([number, label, value], index) => (
          <div className={styles.pipelineStep} key={number}>
            <span className={styles.stepNumber}>{number}</span>
            <span className={styles.stepLabel}>{label}</span>
            <span className={index === 0 ? styles.stepValue : styles.stepQuiet}>
              {value}
            </span>
          </div>
        ))}
      </div>
    </section>
  );
}

function Metrics() {
  return (
    <div className={styles.metrics}>
      <div className={styles.metric}>
        <span className={styles.metricLabel}>Requests checked</span>
        <strong>1,284</strong>
        <small>↑ 12% this week</small>
      </div>
      <div className={styles.metric}>
        <span className={styles.metricLabel}>Threats blocked</span>
        <strong>38</strong>
        <small>Across 3 threat types</small>
      </div>
      <div className={styles.metric}>
        <span className={styles.metricLabel}>Avg. overhead</span>
        <strong>4.8<span>ms</span></strong>
        <small>Gate 1 median: 2.4 ms</small>
      </div>
    </div>
  );
}

function SentinelPreview() {
  return (
    <div className={`${styles.mockApp} ${styles.sentinelApp}`}>
      <aside className={styles.sentinelRail}>
        <BrandMark />
        <div className={styles.railItems}>
          <span className={`${styles.railItem} ${styles.railActive}`}>◈</span>
          <span className={styles.railItem}>⌁</span>
          <span className={styles.railItem}>▤</span>
          <span className={styles.railItem}>⚙</span>
        </div>
        <span className={styles.railAvatar}>S</span>
      </aside>
      <div className={styles.mockMain}>
        <header className={styles.mockTopbar}>
          <span className={styles.breadcrumb}>Workspace <span>/</span> Overview</span>
          <span className={styles.topbarStatus}><StatusDot /> Protection active</span>
        </header>
        <div className={styles.mockContent}>
          <div className={styles.mockTitle}>
            <div><span className={styles.eyebrow}>MONDAY, DECEMBER 7</span><h2>Security overview</h2></div>
            <button type="button" className={styles.subtleButton}>Last 24 hours⌄</button>
          </div>
          <Metrics />
          <div className={styles.sentinelGrid}>
            <PromptCard />
            <div className={styles.sideStack}>
              <PipelineCard />
              <section className={styles.activityCard}>
                <div className={styles.panelHeading}><h3>Recent activity</h3><span className={styles.textLink}>View log →</span></div>
                <EventList />
              </section>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

function ClarityPreview() {
  return (
    <div className={`${styles.mockApp} ${styles.clarityApp}`}>
      <header className={styles.clarityTopbar}>
        <div className={styles.clarityBrand}><BrandMark /><strong>promptshield</strong></div>
        <nav className={styles.clarityNav} aria-label="Preview navigation">
          <span className={styles.claritySelected}>Overview</span><span>Playground</span><span>Benchmarks</span><span>Threat log</span>
        </nav>
        <span className={styles.clarityAvatar}>S</span>
      </header>
      <div className={styles.clarityContent}>
        <div className={styles.clarityWelcome}>
          <div><span className={styles.eyebrow}>YOUR SECURITY WORKSPACE</span><h2>Good morning, Sourav</h2><p>Your AI gateway is protected and running smoothly.</p></div>
          <div className={styles.healthScore}><span>SECURITY SCORE</span><strong>98<small>/100</small></strong><div><i /></div></div>
        </div>
        <div className={styles.clarityLayout}>
          <div className={styles.clarityPrimary}><PromptCard /><Metrics /></div>
          <section className={styles.clarityActivity}>
            <div className={styles.panelHeading}><div><span className={styles.eyebrow}>LIVE FEED</span><h3>Recent activity</h3></div><span className={styles.textLink}>See all</span></div>
            <EventList />
            <div className={styles.clarityHint}><span>✦</span><div><strong>Looking good</strong><p>No unresolved security issues. Your protection layers are active.</p></div></div>
          </section>
        </div>
      </div>
    </div>
  );
}

function TerminalPreview() {
  return (
    <div className={`${styles.mockApp} ${styles.terminalApp}`}>
      <header className={styles.terminalTopbar}>
        <div className={styles.terminalBrand}><span className={styles.terminalGlyph}>PS</span><span>promptshield<span className={styles.terminalSlash}>/</span>console</span></div>
        <span className={styles.terminalConnection}><StatusDot /> gateway.connected</span>
        <span className={styles.terminalVersion}>v1.0.4</span>
      </header>
      <div className={styles.terminalContent}>
        <div className={styles.terminalHeading}><div><span className={styles.terminalPrompt}>$ system status --verbose</span><h2>Defense pipeline</h2></div><span className={styles.terminalUptime}>● ALL SYSTEMS OPERATIONAL</span></div>
        <div className={styles.terminalStats}>
          <div><span>REQUESTS / 24H</span><strong>1,284</strong><small>+12% vs previous</small></div>
          <div><span>THREATS STOPPED</span><strong className={styles.terminalRed}>038</strong><small>3 attack classes</small></div>
          <div><span>AVG LATENCY</span><strong>4.8<small>ms</small></strong><small>p95: 12.2 ms</small></div>
          <div><span>GATE 1 SHORT-CIRCUIT</span><strong className={styles.terminalGreen}>72%</strong><small>zero-cost blocks</small></div>
        </div>
        <div className={styles.terminalGrid}>
          <section className={styles.terminalPipeline}>
            <div className={styles.terminalPanelTitle}><span>PIPELINE TRACE</span><span>4 STAGES</span></div>
            <PipelineCard />
          </section>
          <section className={styles.terminalEvents}>
            <div className={styles.terminalPanelTitle}><span>EVENT STREAM</span><span>TAIL -F</span></div>
            <EventList />
          </section>
        </div>
        <div className={styles.terminalCommand}><span>›</span><span>Paste a prompt to inspect...</span><span className={styles.commandHint}>CTRL + ENTER</span></div>
      </div>
    </div>
  );
}

function ConceptPreview({ id }: { id: ConceptId }) {
  if (id === "clarity") return <ClarityPreview />;
  if (id === "terminal") return <TerminalPreview />;
  return <SentinelPreview />;
}

function ConceptMiniature({ id }: { id: ConceptId }) {
  return (
    <div className={`${styles.miniature} ${styles[`mini${id}`]}`} aria-hidden="true">
      <span /><span /><span /><span /><span /><span /><span />
    </div>
  );
}

export default function DesignPreviewPage() {
  const [selectedId, setSelectedId] = useState<ConceptId>("sentinel");
  const selected = concepts.find((concept) => concept.id === selectedId) ?? concepts[0];

  return (
    <main id="main-content" className={styles.page}>
      <header className={styles.pageHeader}>
        <Link className={styles.pageBrand} href="/">
          <BrandMark /><span>PromptShield <i>DESIGN PREVIEW</i></span>
        </Link>
        <Link className={styles.backLink} href="/">← Back to current app</Link>
      </header>

      <section className={styles.intro}>
        <div className={styles.introCopy}>
          <span className={styles.eyebrow}>THREE DIRECTIONS · ONE PRODUCT</span>
          <h1>Choose how PromptShield should feel.</h1>
          <p>Explore three visual directions for the same security workspace. Pick a concept to see its dashboard preview, then tell me which one you want to take forward.</p>
        </div>
        <span className={styles.previewNotice}><span>✳</span> Visual concepts · Sample data only</span>
      </section>

      <section className={styles.conceptChooser} aria-label="Choose a design concept">
        {concepts.map((concept) => (
          <button
            type="button"
            className={`${styles.conceptCard} ${selectedId === concept.id ? styles.conceptSelected : ""}`}
            key={concept.id}
            aria-pressed={selectedId === concept.id}
            onClick={() => setSelectedId(concept.id)}
          >
            <ConceptMiniature id={concept.id} />
            <span className={styles.conceptMeta}>
              <span className={styles.conceptNumber}>{concept.number}</span>
              <span className={styles.conceptName}>{concept.name}</span>
              <span className={styles.conceptStyle}>{concept.style}</span>
            </span>
            <span className={styles.selectIndicator}>{selectedId === concept.id ? "Selected" : "Preview"}</span>
          </button>
        ))}
      </section>

      <section className={styles.details} aria-live="polite">
        <div className={styles.detailHeading}>
          <div>
            <span className={styles.eyebrow}>CONCEPT {selected.number} · {selected.bestFor.toUpperCase()}</span>
            <h2>{selected.name} <span>— {selected.style}</span></h2>
            <p>{selected.description}</p>
          </div>
          <span className={styles.detailCounter}>{selected.number} <i>/ 03</i></span>
        </div>
        <div className={styles.previewFrame}>
          <div className={styles.browserBar}>
            <div className={styles.browserDots}><i /><i /><i /></div>
            <span className={styles.browserAddress}><span>⌑</span> app.promptshield.dev / dashboard</span>
            <span className={styles.previewOnly}>PREVIEW</span>
          </div>
          <ConceptPreview id={selected.id} />
        </div>
      </section>

      <footer className={styles.pageFooter}>
        <span>These are visual directions, not live dashboards.</span>
        <span>Select your favorite and I’ll apply it to the real app.</span>
      </footer>
    </main>
  );
}
