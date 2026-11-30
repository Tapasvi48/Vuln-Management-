import { useMemo, useState } from "react";
import type { ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { getCisoOverview, type CisoOverview as Overview } from "../../api/client";
import { AnalyticsPanel } from "./AnalyticsPanel";

/**
 * Posture board. One question first - where is the exposure, and is it closing faster than
 * it opens - then what needs action, then where it sits. Detail is folded away.
 * Everything comes from /api/dashboard/ciso; nothing is sampled.
 */

export const SIGNAL = {
  critical: "#e5644e",
  high: "#dfa13a",
  medium: "#c8b45a",
  low: "#5fae86",
  info: "#7f9ec6",
  muted: "#59606b",
};

const PRIORITIES: [string, string, string][] = [
  ["critical", "Critical", SIGNAL.critical],
  ["high", "High", SIGNAL.high],
  ["medium", "Medium", SIGNAL.medium],
  ["low", "Low", SIGNAL.low],
  ["unscored", "Not scored", SIGNAL.muted],
];

const fmt = (n: number | null | undefined) => (n == null ? "—" : n.toLocaleString());

/** The exposure strip: every open unique vulnerability, split by priority, counts on it. */
export function ExposureStrip({ counts, onPick }: { counts: Record<string, number>; onPick: (p: string) => string }) {
  const total = PRIORITIES.reduce((n, [k]) => n + (counts[k] ?? 0), 0);
  if (total === 0) return <div className="pb-empty">No open vulnerabilities.</div>;
  return (
    <div className="pb-strip" role="list" aria-label="Open vulnerabilities by priority">
      {PRIORITIES.map(([k, label, color]) => {
        const n = counts[k] ?? 0;
        if (!n) return null;
        const share = n / total;
        return (
          <Link role="listitem" key={k} to={onPick(k)} className="pb-seg" title={`${label}: ${n.toLocaleString()}`}
            style={{ flexGrow: Math.max(share, 0.06), ["--seg" as string]: color }}>
            <span className="pb-seg-n num">{fmt(n)}</span>
            <span className="pb-seg-l">{label}</span>
          </Link>
        );
      })}
    </div>
  );
}

/** Opened vs closed per week - is the backlog shrinking? */
function FlowChart({ trend }: { trend: Overview["trend"] }) {
  const weeks = trend.slice(-12);
  const max = Math.max(1, ...weeks.flatMap((w) => [w.opened, w.closed]));
  const net = weeks.reduce((n, w) => n + w.closed - w.opened, 0);
  if (weeks.length === 0) return null;
  const W = 300, H = 92, gap = 4, bw = (W - gap * (weeks.length - 1)) / weeks.length;
  return (
    <div className="pb-flow">
      <div className="row" style={{ gap: 12, marginBottom: 8 }}>
        <span className="pb-k">Last {weeks.length} weeks</span>
        <span className="right pb-legend">
          <i style={{ background: SIGNAL.high }} />opened <i style={{ background: SIGNAL.low, marginLeft: 10 }} />closed
        </span>
      </div>
      <svg viewBox={`0 0 ${W} ${H}`} width="100%" height={H} role="img"
        aria-label={`Opened versus closed per week; net ${net >= 0 ? "reduction" : "growth"} of ${Math.abs(net)}`}>
        <line x1="0" x2={W} y1={H / 2} y2={H / 2} stroke="var(--line-2)" strokeWidth="1" />
        {weeks.map((w, i) => {
          const x = i * (bw + gap);
          const up = (w.opened / max) * (H / 2 - 2);
          const down = (w.closed / max) * (H / 2 - 2);
          return (
            <g key={w.week_start}>
              <title>{`Week of ${new Date(w.week_start).toLocaleDateString()}: ${w.opened} opened, ${w.closed} closed`}</title>
              <rect x={x} y={H / 2 - up} width={bw} height={up} rx="1.5" fill={SIGNAL.high} opacity="0.85" />
              <rect x={x} y={H / 2} width={bw} height={down} rx="1.5" fill={SIGNAL.low} opacity="0.85" />
            </g>
          );
        })}
      </svg>
      <div className="pb-net">
        {net === 0 ? "Backlog flat" : net > 0 ? `Backlog down ${fmt(net)}` : `Backlog up ${fmt(-net)}`}
      </div>
    </div>
  );
}

export function ActionTile({ value, label, hint, color, to }: { value: number; label: string; hint?: ReactNode; color: string; to: string }) {
  const hot = value > 0;
  return (
    <Link to={to} className={`pb-act${hot ? " hot" : ""}`} style={{ ["--act" as string]: color }}>
      <span className="pb-act-n num">{fmt(value)}</span>
      <span className="pb-act-l">{label}</span>
      {hint && <span className="pb-act-h">{hint}</span>}
    </Link>
  );
}

function Stat({ value, label, color }: { value: ReactNode; label: string; color?: string }) {
  return (
    <div className="pb-stat">
      <span className="num" style={{ color }}>{value}</span>
      <span>{label}</span>
    </div>
  );
}

const DIMS = ["lob", "node_type", "oem_vendor"];

/** Where the exposure sits: rows by the chosen dimension, priority as heat. */
function WhereTable({ d, by, setBy }: { d: Overview; by: string; setBy: (v: string) => void }) {
  const [wide, setWide] = useState(false);
  const [all, setAll] = useState(false);
  const primary = d.dimensions.filter((x) => DIMS.includes(x.key));
  const more = d.dimensions.filter((x) => !DIMS.includes(x.key));
  const label = d.dimensions.find((x) => x.key === d.dimension)?.label ?? "";
  const rows = all ? d.breakdown : d.breakdown.slice(0, 8);
  const maxOpen = Math.max(1, ...d.breakdown.map((r) => r.open));
  const heat = (v: number, color: string) => ({
    background: v ? `color-mix(in srgb, ${color} ${Math.min(40, 10 + (v / maxOpen) * 30)}%, transparent)` : "transparent",
    color: v ? "var(--fg)" : "var(--fg-4)",
  });
  const extra: [string, (r: Overview["breakdown"][number]) => number][] = [
    ["Unique CVEs", (r) => r.unique_cves], ["New this month", (r) => r.new_this_month],
    ["Fixed this month", (r) => r.remediated_this_month], ["Host fixes", (r) => r.hosts_fixed_this_month],
    ["Exceptions", (r) => r.exceptions], ["Rollout pending", (r) => r.rollout_pending],
    ["No solution", (r) => r.no_solution], ["No remark", (r) => r.no_remark],
  ];
  return (
    <section className="pb-panel">
      <div className="row wrap" style={{ gap: 10, marginBottom: 12 }}>
        <h2 className="pb-h">Where it sits</h2>
        <div className="seg">
          {primary.map((x) => <button key={x.key} aria-pressed={d.dimension === x.key} onClick={() => setBy(x.key)}>{x.label}</button>)}
        </div>
        {more.length > 0 && (
          <select className="sel" style={{ height: 30 }} aria-label="Group by another field"
            value={more.some((m) => m.key === by) ? by : ""} onChange={(e) => e.target.value && setBy(e.target.value)}>
            <option value="">Other field…</option>
            {more.map((x) => <option key={x.key} value={x.key}>{x.label}</option>)}
          </select>
        )}
        <button className="btn btn-ghost btn-sm right" onClick={() => setWide(!wide)}>{wide ? "Fewer columns" : "More columns"}</button>
      </div>
      <div className="tscroll" style={{ maxHeight: "none" }}>
        <table className="pb-table">
          <thead>
            <tr>
              <th style={{ textAlign: "left" }}>{label}</th>
              <th style={{ textAlign: "left", width: "26%" }}>Open</th>
              <th>Critical</th><th>High</th><th>Overdue</th>
              {wide && extra.map(([h]) => <th key={h}>{h}</th>)}
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.key}>
                <td className="pb-name">{r.key}</td>
                <td>
                  <div className="row" style={{ gap: 8 }}>
                    <div className="pb-bar"><i style={{ width: `${(r.open / maxOpen) * 100}%` }} /></div>
                    <span className="num" style={{ minWidth: 40, textAlign: "right" }}>{fmt(r.open)}</span>
                  </div>
                </td>
                <td className="num pb-heat" style={heat(r.critical, SIGNAL.critical)}>{fmt(r.critical)}</td>
                <td className="num pb-heat" style={heat(r.high, SIGNAL.high)}>{fmt(r.high)}</td>
                <td className="num pb-heat" style={heat(r.overdue, SIGNAL.critical)}>{fmt(r.overdue)}</td>
                {wide && extra.map(([h, get]) => <td key={h} className="num" style={{ textAlign: "center", color: get(r) ? "var(--fg-2)" : "var(--fg-4)" }}>{fmt(get(r))}</td>)}
              </tr>
            ))}
            {d.breakdown.length === 0 && <tr><td colSpan={5} className="empty">Upload a scan to see where vulnerabilities sit.</td></tr>}
          </tbody>
        </table>
      </div>
      {d.breakdown.length > 8 && (
        <button className="link" style={{ marginTop: 10, fontSize: 13 }} onClick={() => setAll(!all)}>
          {all ? "Show top 8" : `Show all ${d.breakdown.length}`}
        </button>
      )}
    </section>
  );
}

export function CisoOverview({ lob }: { lob?: string }) {
  const [by, setBy] = useState("lob");
  const query = useQuery({ queryKey: ["ciso", by, lob ?? ""], queryFn: () => getCisoOverview(by, lob) });
  const d = query.data;
  const vulnLink = useMemo(() => (p: string) => (p === "unscored" ? "/vulnerabilities" : `/vulnerabilities?priority=${p}`), []);
  if (!d) return <div className="pb-panel sub">{query.isError ? "Could not load the overview." : "Loading…"}</div>;

  const slaTotal = d.overdue + d.within_sla;
  const slaPct = slaTotal > 0 ? Math.round((d.within_sla / slaTotal) * 100) : null;

  return (
    <div className="pb">
      <section className="pb-hero">
        <div className="pb-hero-main">
          <div className="pb-total">
            <span className="pb-total-n num">{fmt(d.open_total)}</span>
            <span className="pb-total-l">open vulnerabilities
              <span className="pb-sub"> on {fmt(d.open_instances)} host findings · {fmt(d.unique_cves_open)} CVEs</span>
            </span>
          </div>
          <ExposureStrip counts={d.open_by_priority} onPick={vulnLink} />
        </div>
        <FlowChart trend={d.trend} />
      </section>

      <section className="pb-acts" aria-label="Needs action">
        <ActionTile value={d.overdue} label="Overdue" color={SIGNAL.critical} to="/remediation"
          hint={slaPct == null ? undefined : `${slaPct}% on time`} />
        <ActionTile value={d.exploited_open} label="Exploited in the wild" color={SIGNAL.critical} to="/vulnerabilities" />
        <ActionTile value={d.due_soon} label="Due soon" color={SIGNAL.high} to="/remediation" />
        <ActionTile value={d.exceptions_expiring_30d} label="Exceptions expiring" color={SIGNAL.info} to="/exceptions"
          hint={`${fmt(d.exception_records)} in force`} />
        <ActionTile value={d.assets_stale_30d} label="Assets not scanned 30d" color={SIGNAL.high} to="/assets"
          hint={`of ${fmt(d.assets_total)}`} />
      </section>

      <section className="pb-progress" aria-label="Remediation progress">
        <Stat value={fmt(d.remediated_this_week)} label="fixed this week" color={SIGNAL.low} />
        <Stat value={fmt(d.remediated_this_month)} label="fixed this month" color={SIGNAL.low} />
        <Stat value={fmt(d.new_this_month)} label="new this month" />
        <Stat value={d.remediation_rate == null ? "—" : `${d.remediation_rate}%`} label="fix rate" />
        <Stat value={d.mean_days_to_close == null ? "—" : `${d.mean_days_to_close}d`} label="mean time to fix" />
        <Stat value={fmt(d.hosts_fixed_this_month)} label="host fixes verified" />
      </section>

      <WhereTable d={d} by={by} setBy={setBy} />

      <details className="pb-fold">
        <summary>Explore trends</summary>
        <div style={{ paddingTop: 12 }}><AnalyticsPanel lob={lob} /></div>
      </details>
    </div>
  );
}
