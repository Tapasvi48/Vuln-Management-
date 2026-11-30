import { useState } from "react";
import type { ReactNode } from "react";
import { Tone } from "./kit";
import type { ScoreBreakdown, SignalContribution } from "../../api/client";

/**
 * "Why this priority" - each signal is a row you can open to see exactly how it was worked
 * out: node criticality down to its five factor ratings, CVE risk with CrowdStrike's view and
 * every public source beside it, every piece of exploit evidence with where it came from,
 * and the host count.
 */

const FACTORS: [string, string][] = [
  ["service_impact", "Service impact"], ["data_sensitivity", "Data sensitivity"],
  ["exposure", "External exposure"], ["control_reach", "Control reach"], ["regulatory", "Regulatory"],
];
const SOURCE_NAME: Record<string, string> = {
  cisa_kev: "CISA KEV", vulncheck_kev: "VulnCheck KEV", greynoise_active_exploitation: "GreyNoise",
  crowdstrike_actively_used: "CrowdStrike (actively used)", crowdstrike_exploit_available: "CrowdStrike (exploit available)",
  crowdstrike_telecom_actor: "CrowdStrike (telecom adversary)", telecom_campaign: "Telecom watchlist",
  exploitdb: "ExploitDB", metasploit: "Metasploit", nuclei: "Nuclei", github_poc: "GitHub PoC",
  trickest: "trickest", sploitus: "Sploitus", attackerkb: "AttackerKB", circl: "CIRCL",
};
const EXPRT_TONE: Record<string, string> = { CRITICAL: "crit", HIGH: "high", MEDIUM: "med", LOW: "low" };
const EASY: Record<string, string[]> = { AV: ["N"], AC: ["L"], PR: ["N"], UI: ["N"] };

function Line({ k, children }: { k: string; children: ReactNode }) {
  return (
    <div className="row" style={{ alignItems: "flex-start", gap: 12, padding: "3px 0" }}>
      <span className="sub" style={{ width: 150, flex: "none" }}>{k}</span>
      <span style={{ fontSize: 13, minWidth: 0 }}>{children}</span>
    </div>
  );
}

function NodeDetail({ b }: { b: ScoreBreakdown }) {
  const n = b.node_criticality;
  if (!n) return <span className="sub">Not recorded for this score - rescore to fill it in.</span>;
  const entry = n.catalog_entry;
  const weights = n.factor_weights ?? {};
  const totalW = Object.values(weights).reduce((a, v) => a + v, 0) || 1;
  const peak = n.peak_share ?? 0.4;
  const scaled = (r: number) => (r - 1) / 4;
  const avg = entry?.factors ? FACTORS.reduce((a, [k]) => a + (weights[k] ?? 0) * scaled(entry.factors![k] ?? 3), 0) / totalW : null;
  const pk = entry?.factors ? Math.max(...FACTORS.filter(([k]) => (weights[k] ?? 0) > 0).map(([k]) => scaled(entry.factors![k] ?? 3))) : null;
  return (
    <div className="stack" style={{ gap: 10 }}>
      <Line k="Criticality">{n.value}/10 <span className="sub">· {{ asset_label: "set on this host", rule: "override", telecom_catalog: "telecom catalog", default: "default" }[n.source] ?? n.source}</span></Line>
      {entry && (
        <>
          <Line k="Catalog node type">{entry.name} <span className="sub">· {entry.domain}{entry.criticality != null && n.source !== "telecom_catalog" ? ` · catalog would give ${entry.criticality}/10` : ""}</span></Line>
          <Line k="Why it matters">{entry.rationale}</Line>
          {entry.factors && (
            <div className="stack" style={{ gap: 6 }}>
              {FACTORS.map(([k, label]) => {
                const r = entry.factors![k] ?? 3;
                return (
                  <div key={k} className="row" style={{ gap: 10 }}>
                    <span className="sub" style={{ width: 150, flex: "none" }}>{label} <span className="num">({Math.round(((weights[k] ?? 0) / totalW) * 100)}%)</span></span>
                    <div className="meter" style={{ flex: 1, maxWidth: 220 }}><i style={{ width: `${(r / 5) * 100}%`, background: r >= 5 ? "#e5644e" : r >= 4 ? "#dfa13a" : "#60a5fa" }} /></div>
                    <b className="num" style={{ width: 30 }}>{r}/5</b>
                  </div>
                );
              })}
              {avg != null && pk != null && (
                <div className="sub num" style={{ padding: "8px 10px", borderRadius: 8, background: "var(--panel)" }}>
                  weighted average {avg.toFixed(2)} · highest factor {pk.toFixed(2)} → 1 + 9 × ({(1 - peak).toFixed(1)} × {avg.toFixed(2)} + {peak.toFixed(1)} × {pk.toFixed(2)}) = <b style={{ color: "var(--fg)" }}>{Math.round(1 + 9 * ((1 - peak) * avg + peak * pk))}/10</b>
                </div>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}

function CveDetail({ b }: { b: ScoreBreakdown }) {
  const p = b.cve_profile;
  const cs = b.crowdstrike;
  if (!p) return <span className="sub">Not recorded for this score - rescore to fill it in.</span>;
  const usedExprt = p.source === "crowdstrike" || p.source === "exprt";
  return (
    <div className="stack" style={{ gap: 10 }}>
      <Line k="Rating used">
        {p.rating ? <Tone tone={EXPRT_TONE[p.rating] ?? "off"}>{p.rating}</Tone> : "—"}{" "}
        <span className="sub">{usedExprt ? "CrowdStrike ExPRT" : `public rating — CrowdStrike does not rate this CVE`}</span>
      </Line>
      {!usedExprt && (p.rating_facts ?? []).length > 0 && <Line k="Based on">{(p.rating_facts ?? []).join(" · ")}</Line>}
      <div className="cap" style={{ marginTop: 2 }}>CrowdStrike</div>
      {cs && cs.covered_cves.length > 0 ? (
        <>
          <Line k="ExPRT rating">{p.exprt_rating ? <Tone tone={EXPRT_TONE[p.exprt_rating] ?? "off"}>{p.exprt_rating}</Tone> : "—"}</Line>
          <Line k="Exploit status">{p.exploit_status_label ?? "—"} <span className="sub">· sets the priority floor, not the score</span></Line>
          {cs.actors.length > 0 && <Line k="Adversaries">{cs.actors.join(", ")}{cs.telecom_actors.length ? <span style={{ color: "#f9a8d4" }}> · telecom-targeting: {cs.telecom_actors.join(", ")}</span> : ""}</Line>}
          {cs.remediation.length > 0 && <Line k="CrowdStrike fix">{cs.remediation.map((r) => [r.title, r.action].filter(Boolean).join(" — ")).join("; ")}</Line>}
          {(cs.vendor_advisory ?? []).length > 0 && (
            <Line k="Vendor advisories">
              <span className="stack" style={{ gap: 2 }}>
                {(cs.vendor_advisory ?? []).map((u) => <a key={u} href={u} target="_blank" rel="noopener noreferrer" style={{ textDecoration: "underline", wordBreak: "break-all" }}>{u}</a>)}
              </span>
            </Line>
          )}
          <Line k="CVEs it knows">{cs.covered_cves.join(", ")}</Line>
        </>
      ) : (
        <span className="sub">No CrowdStrike data for {p.cves?.join(", ") || "this finding"} (not seen on a Falcon-managed host).</span>
      )}
      <div className="cap" style={{ marginTop: 2 }}>Public sources {usedExprt && <span className="sub" style={{ textTransform: "none", letterSpacing: 0 }}>— for context; ExPRT already covers them</span>}</div>
      <Line k="CVSS v3">{p.cvss_v3 != null ? p.cvss_v3.toFixed(1) : "—"}{p.vector_summary ? ` · ${p.vector_summary}` : ""}</Line>
      {p.vector_metrics.length > 0 && (
        <div className="row wrap" style={{ gap: 6, paddingLeft: 162 }}>
          {p.vector_metrics.map((m) => <span key={m.key} className={`tone ${EASY[m.key]?.includes(m.code) ? "crit" : "off"}`} style={{ fontWeight: 500 }}>{m.label}: {m.value}</span>)}
        </div>
      )}
      <Line k="EPSS">{p.epss_score != null ? `${(p.epss_score * 100).toFixed(2)}% chance of exploitation in 30 days` : "—"}{p.epss_percentile != null ? ` · percentile ${(p.epss_percentile * 100).toFixed(0)}` : ""}</Line>
      <Line k="CISA KEV">{p.is_kev ? <Tone tone="crit">Listed</Tone> : "Not listed"}</Line>
    </div>
  );
}

function EvidenceDetail({ b }: { b: ScoreBreakdown }) {
  const ev = b.evidence ?? [];
  const links = b.exploit_links ?? {};
  const intel = b.telecom_intel;
  return (
    <div className="stack" style={{ gap: 10 }}>
      {ev.length === 0 ? (
        <span className="sub">Nothing found in CrowdStrike, CISA / VulnCheck KEV, GreyNoise, Metasploit / ExploitDB, PoC feeds or the telecom watchlist.</span>
      ) : (
        <>
          <span className="sub">The strongest piece counts; the rest are shown so you can see everything that was found.</span>
          {ev.map((e) => (
            <div key={e.tier} className="row" style={{ gap: 10 }}>
              <span style={{ width: 18 }}>{e.used ? "★" : ""}</span>
              <span className="grow" style={{ fontSize: 13, fontWeight: e.used ? 600 : 400 }}>{e.label}</span>
              <div className="meter" style={{ width: 120 }}><i style={{ width: `${e.strength * 100}%`, background: e.used ? "#e5644e" : "#64748b" }} /></div>
              <span className="num" style={{ width: 40, textAlign: "right" }}>{Math.round(e.strength * 100)}%</span>
            </div>
          ))}
        </>
      )}
      {(b.exploit_sources ?? []).length > 0 && (
        <Line k="Sources">{(b.exploit_sources ?? []).map((s) => SOURCE_NAME[s] ?? s).join(", ")}</Line>
      )}
      {intel?.campaign.map((c) => <Line key={c.cve_id} k="Telecom watchlist">{c.cve_id} — {c.campaign}{c.source ? ` (${c.source})` : ""}</Line>)}
      {intel?.weaknesses.map((w) => <Line key={w.id} k="Weak configuration">{w.label} — {w.why}</Line>)}
      {Object.entries(links).filter(([, v]) => v.length).length > 0 && (
        <div className="stack" style={{ gap: 2 }}>
          {Object.entries(links).flatMap(([src, urls]) => urls.map((u) => (
            <a key={u} href={u} target="_blank" rel="noopener noreferrer" className="sub" style={{ textDecoration: "underline", wordBreak: "break-all" }}>
              {SOURCE_NAME[src] ?? src}: {u}
            </a>
          )))}
        </div>
      )}
    </div>
  );
}

function HostsDetail({ c }: { c: SignalContribution }) {
  return (
    <div className="stack" style={{ gap: 6 }}>
      <Line k="Open hosts">{c.detail}</Line>
      <span className="sub">Log-scaled so a minor issue on thousands of hosts cannot outrank an exploited flaw on a few critical nodes: 1 host earns little, the full share is reached around 500.</span>
    </div>
  );
}

export function WhyPriority({ breakdown, rationale, header }: { breakdown: ScoreBreakdown; rationale?: string | null; header: ReactNode }) {
  const [open, setOpen] = useState<string | null>(null);
  const contributions = (breakdown.contributions ?? []).slice().sort((a, b) => b.points - a.points);
  const controls = breakdown.compensating_controls ?? [];

  return (
    <div className="panel panel-p stack" style={{ gap: 12 }}>
      <span className="cap">Why this priority</span>
      {header}
      {rationale && <div style={{ fontSize: 13 }}>{rationale}</div>}
      <div className="stack" style={{ gap: 4 }}>
        {contributions.map((c) => {
          const isOpen = open === c.key;
          return (
            <div key={c.key} style={{ borderRadius: 10, background: isOpen ? "var(--panel-2)" : "transparent", boxShadow: isOpen ? "inset 0 0 0 1px var(--line-2)" : undefined }}>
              <button type="button" className="whyrow" aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : c.key)}>
                <span style={{ width: 12, color: "var(--fg-3)" }}>{isOpen ? "▾" : "▸"}</span>
                <span style={{ width: 150, flex: "none", textAlign: "left" }}>
                  <span style={{ fontSize: 13, fontWeight: 500 }}>{c.label}</span>
                  <span className="sub" style={{ display: "block", fontSize: 11.5 }}>{c.detail.split(" - ")[0]}</span>
                </span>
                <span className="meter" style={{ flex: 1 }}><i style={{ width: `${Math.min(c.normalized * 100, 100)}%`, background: "#e5644e" }} /></span>
                <b className="num" style={{ width: 54, textAlign: "right" }}>{c.points.toFixed(0)}<span className="sub">/{c.weight.toFixed(0)}</span></b>
              </button>
              {isOpen && (
                <div style={{ padding: "4px 14px 14px 36px" }}>
                  {c.key === "node_criticality" && <NodeDetail b={breakdown} />}
                  {c.key === "threat" && (
                    <div className="stack" style={{ gap: 14 }}>
                      <CveDetail b={breakdown} />
                      <div className="cap">Exploit evidence found</div>
                      <EvidenceDetail b={breakdown} />
                    </div>
                  )}
                  {(c.key === "cve_risk") && <CveDetail b={breakdown} />}
                  {(c.key === "exploit_evidence") && <EvidenceDetail b={breakdown} />}
                  {c.key === "host_count" && <HostsDetail c={c} />}
                </div>
              )}
            </div>
          );
        })}
      </div>
      {controls.length > 0 && (
        <div className="row wrap" style={{ gap: 8 }}>
          <span className="sub">Compensating control:</span>
          {controls.map((c) => <Tone key={c.id} tone="low">{c.name} −{c.reduction_pct}%</Tone>)}
          <span className="sub">score {Math.round(breakdown.base_score ?? 0)} → {Math.round(breakdown.score ?? 0)}</span>
        </div>
      )}
    </div>
  );
}
