import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Icon, type IconName } from "../components/uvm/Icon";
import { RescoreButton } from "../components/uvm/kit";
import { getScoringConfig, type ScoringConfig } from "../api/client";
import { IntelFeedsTable } from "../components/settings/ExploitIntelPanels";
import { RiskScoringPanel } from "../components/settings/RiskScoringPanel";
import { CrowdStrikePanel } from "../components/settings/CrowdStrikePanel";
import { TelecomCriticalityPanel } from "../components/settings/TelecomCriticalityPanel";
import { TelecomIntelPanel } from "../components/settings/TelecomIntelPanel";
import { ControlsPanel } from "../components/settings/ControlsPanel";
import { RemediationPolicyPanel } from "../components/settings/RemediationPolicyPanel";
import { TenableScPanel } from "../components/settings/TenableScPanel";

/**
 * Settings — everything that decides a vulnerability's priority and its deadline.
 *
 * Ordered the way the score is built: the signals, what the node is, what is known about
 * the CVE, what lowers the risk, and then what the priority means in days.
 *
 * Threat intel is one section with three tabs rather than three sections: CrowdStrike is
 * the primary source, the telecom watchlist is the team's own, and the public feeds are the
 * fallback for CVEs CrowdStrike has not seen. Listing them as peers made it look as though
 * the same fact was being collected three times.
 */

const SECTIONS: { key: string; icon: IconName; label: string; title: string; body: string }[] = [
  { key: "scoring", icon: "scale", label: "Risk scoring", title: "Risk scoring", body: "Four signals make the 0–100 score. Set how much each one matters." },
  { key: "nodes", icon: "net", label: "Node criticality", title: "Node criticality", body: "What each inventory node type is, and how critical it is (1–10)." },
  { key: "intel", icon: "shield", label: "Threat intel", title: "Threat intel", body: "Where exploit evidence and CVE risk come from." },
  { key: "scanner", icon: "server", label: "Scanner sync", title: "Tenable Security Center", body: "Pull finished scans automatically and route each to its LOB." },
  { key: "controls", icon: "check", label: "Compensating controls", title: "Compensating controls", body: "Controls that lower the score of what they protect." },
  { key: "remediation", icon: "clock", label: "Remediation deadlines", title: "Remediation deadlines", body: "Days allowed per priority, and automatic follow-up." },
];

const INTEL_TABS = [
  { key: "crowdstrike", label: "CrowdStrike" },
  { key: "telecom", label: "Telecom intel" },
  { key: "feeds", label: "Public feeds (fallback)" },
];

export function ConsoleSettingsPage() {
  const [section, setSection] = useState("scoring");
  const [intelTab, setIntelTab] = useState("crowdstrike");
  const configQuery = useQuery({ queryKey: ["scoring-config"], queryFn: getScoringConfig });
  const config = (configQuery.data ?? null) as ScoringConfig | null;
  const active = SECTIONS.find((s) => s.key === section)!;

  return (
    <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 230px) minmax(0, 1fr)", gap: 16, alignItems: "start" }}>
      <aside className="panel" style={{ padding: 12, position: "sticky", top: 72 }}>
        <span className="cap" style={{ display: "block", padding: "4px 10px 10px" }}>
          Settings
        </span>
        <div className="setnav">
          {SECTIONS.map((s) => (
            <button key={s.key} className="snav" aria-current={section === s.key} onClick={() => setSection(s.key)}>
              <Icon name={s.icon} size={16} strokeWidth={1.7} />
              <span>{s.label}</span>
              {s.key === "scoring" && config && (
                <small>
                  {config.options.enabled_signals.length}/{config.signals.length}
                </small>
              )}
            </button>
          ))}
        </div>
        <div className="stack" style={{ padding: "10px 10px 0", gap: 6, borderTop: "1px solid var(--line)", marginTop: 10 }}>
          <Link className="sub" to="/settings/legacy/scoring/node-criticality">Criticality by OEM / MSP / site →</Link>
          <Link className="sub" to="/settings/legacy/ai">AI remediation model →</Link>
        </div>
        <div style={{ padding: "12px 6px 4px" }}>
          <RescoreButton label="Rescore all" />
        </div>
      </aside>

      <div className="stack" style={{ minWidth: 0 }}>
        <div>
          <div className="sect-title">{active.title}</div>
          <div className="sub" style={{ marginTop: 4 }}>
            {active.body}
          </div>
        </div>

        {section === "scoring" && <RiskScoringPanel />}
        {section === "nodes" && <TelecomCriticalityPanel />}
        {section === "intel" && (
          <>
            <div className="seg" style={{ alignSelf: "flex-start" }}>
              {INTEL_TABS.map((t) => (
                <button key={t.key} aria-pressed={intelTab === t.key} onClick={() => setIntelTab(t.key)}>
                  {t.label}
                </button>
              ))}
            </div>
            {intelTab === "crowdstrike" && <CrowdStrikePanel />}
            {intelTab === "telecom" && <TelecomIntelPanel />}
            {intelTab === "feeds" && (
              <>
                <div className="sub">
                  Used for exploit evidence, and for CVE risk only where CrowdStrike has no rating.
                </div>
                <IntelFeedsTable />
              </>
            )}
          </>
        )}
        {section === "scanner" && <TenableScPanel />}
        {section === "controls" && <ControlsPanel />}
        {section === "remediation" && <RemediationPolicyPanel />}
      </div>
    </div>
  );
}
