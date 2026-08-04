import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Icon, type IconName } from "../components/uvm/Icon";
import { getScoringConfig, type ScoringConfig } from "../api/client";
import { OllamaConnectionPanel, ModelSelectionPanel } from "../components/settings/AiModelPanels";
import { IntelFeedsTable } from "../components/settings/ExploitIntelPanels";
import { RiskScoringPanel } from "../components/settings/RiskScoringPanel";
import { PrioritizationCoverage as PrioritizationCoveragePanel } from "../components/uvm/PrioritizationCoverage";

/**
 * Settings — a direct port of designs/uvm/settings.html.
 *
 * A two-column form, not a dashboard: the section list stays put and only the pane
 * scrolls, so you never lose your place mid-change.
 *
 * SOP rules, Unified (dedup), Template fields and Contact types moved out to top-level
 * rail pages (/sop-rules, /unified, /template-fields, /contact-types). "AI & model" and
 * "Exploit feeds" are wired to the real API here: per-feed Test buttons, the VulnCheck /
 * GreyNoise API-key inputs, and the exact URL each feed is fetched from.
 */

// `meta` is filled from live config where there is a real number to show — the mock's
// hardcoded "8 signals" was wrong in both directions: the engine has six, and how many are
// switched on is a setting the user changes on this very page.
const SECTIONS: { key: string; icon: IconName; label: string; meta?: string }[] = [
  { key: "scoring", icon: "scale", label: "Risk scoring" },
  // Coverage sits next to the two sections that decide it: the weights that score a finding
  // and the model that has to be reachable for the AI tier to contribute anything.
  { key: "coverage", icon: "binoc", label: "Prioritization coverage" },
  { key: "ai", icon: "spark", label: "AI & model" },
  { key: "feeds", icon: "shield", label: "Exploit feeds", meta: "API keys" },
];

function SectionHead({ title, body }: { title: string; body: string }) {
  return (
    <div>
      <div className="sect-title">{title}</div>
      <p className="hint" style={{ marginTop: 6 }}>
        {body}
      </p>
    </div>
  );
}

export function ConsoleSettingsPage() {
  const [section, setSection] = useState("scoring");
  // Shared with RiskScoringPanel through the query cache, so the count in the rail and the
  // panel's own header can never disagree.
  const configQuery = useQuery({ queryKey: ["scoring-config"], queryFn: getScoringConfig });
  const config = (configQuery.data ?? null) as ScoringConfig | null;
  const signalMeta = config
    ? `${config.options.enabled_signals.length}/${config.signals.length} signals`
    : undefined;

  return (
    <div
      style={{
        display: "grid",
        gridTemplateColumns: "minmax(0, 250px) minmax(0, 1fr)",
        gap: 16,
        alignItems: "start",
      }}
    >
      <aside className="panel" style={{ padding: 12, position: "sticky", top: 72 }}>
        <span className="cap" style={{ display: "block", padding: "4px 10px 10px" }}>
          Settings
        </span>
        <div className="setnav">
          {SECTIONS.map((s) => (
            <button
              key={s.key}
              className="snav"
              aria-current={section === s.key}
              onClick={() => setSection(s.key)}
            >
              <Icon name={s.icon} size={16} strokeWidth={1.7} />
              <span>{s.label}</span>
              {(s.key === "scoring" ? signalMeta : s.meta) && (
                <small>{s.key === "scoring" ? signalMeta : s.meta}</small>
              )}
            </button>
          ))}
        </div>
      </aside>

      <div style={{ display: "flex", flexDirection: "column", gap: 14, minWidth: 0 }}>
        {section === "scoring" && (
          <>
            <SectionHead
              title="Risk scoring"
              body="Every vulnerability carries a deterministic 0–100 score built from these signals, and the score decides its bucket. Rate each one 0–10 for how much it should matter; only the ratios between them count, so the score is always out of 100 whatever the ratings add up to."
            />
            <RiskScoringPanel />
          </>
        )}

        {section === "coverage" && (
          <>
            <SectionHead
              title="Prioritization coverage"
              body="How much of the estate is genuinely prioritized, and by what. The AI tier fails open — when the model is unreachable every finding still gets a deterministic score and the run reports success, so the estate can read as fully prioritized with no AI judgment in it. This is where that shows up, and where you fix it without re-scoring everything."
            />
            <PrioritizationCoveragePanel />
          </>
        )}

        {section === "ai" && (
          <>
            <SectionHead
              title="AI & model"
              body="Scoring calls run against an on-premise Ollama instance. Nothing in a vulnerability record leaves this network. Save the connection first, then test it, then pick the model."
            />
            <OllamaConnectionPanel />
            <ModelSelectionPanel />
          </>
        )}

        {section === "feeds" && (
          <>
            <SectionHead
              title="Exploit feeds"
              body="Evidence that something is genuinely being exploited, which outranks CVSS in the scoring model. Test any feed to confirm it is reachable; enter API keys for the two feeds that require one."
            />
            <IntelFeedsTable />
          </>
        )}
      </div>
    </div>
  );
}
