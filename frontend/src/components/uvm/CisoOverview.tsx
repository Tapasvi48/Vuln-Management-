import { useState } from "react";
import type { ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { getCisoOverview } from "../../api/client";
import { AnalyticsPanel } from "./AnalyticsPanel";

/**
 * The estate in the numbers a CISO asks for. Everything comes from /api/dashboard/ciso;
 * nothing is sampled.
 *
 * Remediated = closed in the period, either confirmed by a rescan no longer finding it on
 * any host ("verified") or marked resolved by a person. Host fixes count each
 * (vulnerability, host) a rescan confirmed fixed, so progress on a widespread issue shows
 * before it fully closes.
 */

const PRIMARY_DIMS = ["lob", "oem_vendor", "node_type"];
const C = { crit: "#ff6b57", high: "#fbbf24", med: "#fde047", low: "#4ade80", info: "#93c5fd", pink: "#f9a8d4" };

function Kpi({ label, value, sub, tone, to }: { label: string; value: ReactNode; sub?: ReactNode; tone?: string; to?: string }) {
  const body = (
    <div className="panel panel-p" style={{ display: "flex", flexDirection: "column", gap: 6, height: "100%" }}>
      <span className="cap">{label}</span>
      <b className="num" style={{ fontSize: 26, fontWeight: 650, lineHeight: 1.1, color: tone }}>{value}</b>
      {sub && <span className="sub">{sub}</span>}
    </div>
  );
  return to ? <Link to={to} style={{ display: "block" }}>{body}</Link> : body;
}

/** Critical and high, in their colours, as the line under a headline count. */
function CritHigh({ by, note }: { by: Record<string, number>; note: string }) {
  return (
    <span className="row" style={{ gap: 10 }}>
      <span><b className="num" style={{ color: C.crit, fontSize: 15 }}>{by.critical ?? 0}</b> critical</span>
      <span><b className="num" style={{ color: C.high, fontSize: 15 }}>{by.high ?? 0}</b> high</span>
      <span className="sub">· {note}</span>
    </span>
  );
}

function PriorityBar({ counts }: { counts: Record<string, number> }) {
  const parts: [string, string, number][] = [
    ["Critical", C.crit, counts.critical ?? 0], ["High", C.high, counts.high ?? 0],
    ["Medium", C.med, counts.medium ?? 0], ["Low", C.low, counts.low ?? 0], ["Unscored", "#64748b", counts.unscored ?? 0],
  ];
  const total = parts.reduce((n, p) => n + p[2], 0);
  return (
    <div className="stack" style={{ gap: 8 }}>
      <div className="meter" style={{ height: 10 }}>
        {parts.map(([l, c, n]) => n > 0 && <i key={l} title={`${l} ${n}`} style={{ width: `${(n / Math.max(1, total)) * 100}%`, background: c }} />)}
      </div>
      <div className="row wrap" style={{ gap: 14 }}>
        {parts.map(([l, c, n]) => (
          <span key={l} className="sub row" style={{ gap: 6 }}>
            <i style={{ width: 8, height: 8, borderRadius: 2, background: c, display: "inline-block" }} />{l} <b className="num" style={{ color: "var(--fg)" }}>{n}</b>
          </span>
        ))}
      </div>
    </div>
  );
}

export function CisoOverview({ lob }: { lob?: string }) {
  const [by, setBy] = useState("lob");
  const query = useQuery({ queryKey: ["ciso", by, lob ?? ""], queryFn: () => getCisoOverview(by, lob) });
  const d = query.data;
  if (!d) return <div className="panel panel-p sub">{query.isError ? "Could not load the overview." : "Loading…"}</div>;

  const p = d.open_by_priority;
  const slaTotal = d.overdue + d.within_sla;
  const slaPct = slaTotal > 0 ? Math.round((d.within_sla / slaTotal) * 100) : null;
  const primary = d.dimensions.filter((x) => PRIMARY_DIMS.includes(x.key));
  const more = d.dimensions.filter((x) => !PRIMARY_DIMS.includes(x.key));
  const dimLabel = d.dimensions.find((x) => x.key === d.dimension)?.label ?? "";
  const maxOpen = Math.max(1, ...d.breakdown.map((r) => r.open));

  return (
    <div className="stack" style={{ gap: 16 }}>
      <div className="grid4">
        <Kpi label="Total vulnerabilities" value={d.open_instances} sub={<CritHigh by={d.open_instances_by_priority} note="on every host" />} to="/assets" />
        <Kpi label="Unique vulnerabilities" value={d.open_total} sub={<CritHigh by={p} note="after dedup" />} to="/vulnerabilities" />
        <Kpi label="Unique CVEs" value={d.unique_cves_open} sub={<CritHigh by={d.cves_by_priority} note="with a CVE" />} />
        <Kpi label="Overdue" value={d.overdue} tone={d.overdue ? C.crit : undefined} sub={slaPct == null ? "no deadlines yet" : `${slaPct}% within deadline · ${d.due_soon} due soon`} to="/remediation" />
      </div>

      <div className="panel panel-p stack">
        <div className="row"><span className="h2 grow">Open by priority</span><span className="sub">as of {new Date(d.as_of).toLocaleString()}</span></div>
        <PriorityBar counts={p} />
      </div>

      <div className="grid4">
        <Kpi label="Remediated this week" value={d.remediated_this_week} tone={C.low} sub={`${d.hosts_fixed_this_week} host fixes confirmed by rescan`} />
        <Kpi label="Remediated this month" value={d.remediated_this_month} tone={C.low} sub={`${d.verified_this_month} verified by rescan · rate ${d.remediation_rate ?? 0}%`} />
        <Kpi label="New this month" value={d.new_this_month} tone={C.high} sub={`${d.new_this_week} in the last 7 days`} />
        <Kpi label="Mean days to close" value={d.mean_days_to_close ?? "—"} sub="closed in the last 90 days" />
      </div>

      <div className="grid4">
        <Kpi label="Exceptions (SOD)" value={d.exceptions} tone={C.info} sub={`${d.exception_records} in force · ${d.exceptions_expiring_30d} expire ≤30d`} to="/exceptions" />
        <Kpi label="Exploited in the wild" value={d.exploited_open} tone={d.exploited_open ? C.crit : undefined} sub="open, with real-world exploitation" />
        <Kpi label="Assets not scanned 30d" value={d.assets_stale_30d} tone={d.assets_stale_30d ? C.high : undefined} sub={`of ${d.assets_total} assets`} to="/assets" />
        <Kpi label="Last scan uncredentialed" value={d.assets_uncredentialed} tone={d.assets_uncredentialed ? C.high : undefined} sub="local checks did not run" to="/assets" />
      </div>

      <div className="panel panel-p stack" style={{ gap: 10 }}>
        <span className="h2">Open by solution status</span>
        <div className="grid3">
          {([["solution_available", "Solution available – rollout pending", C.low], ["solution_not_available", "Solution not available", C.high], ["no_remark", "No remark", "#94a3b8"]] as [string, string, string][]).map(([k, label, tone]) => (
            <Link key={k} to="/remediation" className="row" style={{ padding: "10px 12px", borderRadius: 10, background: "var(--panel-2)" }}>
              <i style={{ width: 9, height: 9, borderRadius: 2, background: tone, display: "inline-block" }} />
              <span className="grow" style={{ fontSize: 13 }}>{label}</span>
              <b className="num" style={{ fontSize: 18 }}>{d.status_counts[k] ?? 0}</b>
            </Link>
          ))}
        </div>
      </div>

      <AnalyticsPanel lob={lob} />

      <div className="tablewrap">
        <div className="tbar" style={{ flexWrap: "wrap" }}>
          <span className="h2">By</span>
          <div className="seg">
            {primary.map((dim) => <button key={dim.key} aria-pressed={d.dimension === dim.key} onClick={() => setBy(dim.key)}>{dim.label}</button>)}
          </div>
          {more.length > 0 && (
            <select className="input input-sm" style={{ width: 180 }} aria-label="Other breakdown" value={more.some((m) => m.key === d.dimension) ? d.dimension : ""} onChange={(e) => e.target.value && setBy(e.target.value)}>
              <option value="">More…</option>
              {more.map((dim) => <option key={dim.key} value={dim.key}>{dim.label}</option>)}
            </select>
          )}
          <span className="sub right">{d.breakdown.length} {dimLabel.toLowerCase()}(s)</span>
        </div>
        <div className="tscroll" style={{ maxHeight: 460, minHeight: 0 }}>
          <table>
            <thead>
              <tr>
                <th style={{ textAlign: "left" }}>{dimLabel}</th>
                <th style={{ textAlign: "left", width: 200 }}>Open</th>
                <th>Critical</th><th>High</th><th>Unique CVEs</th><th>Overdue</th>
                <th>New (month)</th><th>Remediated (month)</th><th>Host fixes (month)</th><th>Exceptions</th><th title="Solution available – rollout pending">Rollout pending</th><th>No solution</th><th>No remark</th>
              </tr>
            </thead>
            <tbody>
              {d.breakdown.map((r) => (
                <tr key={r.key}>
                  <td style={{ padding: "9px 14px", fontWeight: 500 }}>{r.key}</td>
                  <td>
                    <div className="row" style={{ gap: 8 }}>
                      <div className="meter" style={{ flex: 1 }}><i style={{ width: `${(r.open / maxOpen) * 100}%`, background: "#60a5fa" }} /></div>
                      <span className="num" style={{ width: 34, textAlign: "right" }}>{r.open}</span>
                    </div>
                  </td>
                  {([[r.critical, C.crit], [r.high, C.high], [r.unique_cves], [r.overdue, C.crit], [r.new_this_month, C.high],
                     [r.remediated_this_month, C.low], [r.hosts_fixed_this_month, C.low], [r.exceptions, C.info], [r.rollout_pending], [r.no_solution], [r.no_remark]] as [number, string?][]).map(([v, tone], i) => (
                    <td key={i} className="num" style={{ textAlign: "center", color: v === 0 ? "var(--fg-4)" : tone }}>{v.toLocaleString()}</td>
                  ))}
                </tr>
              ))}
              {d.breakdown.length === 0 && <tr><td colSpan={13} className="empty">No vulnerabilities yet — upload a scan or connect Tenable.sc.</td></tr>}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
