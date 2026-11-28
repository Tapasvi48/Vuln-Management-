import { useState } from "react";
import type { ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { getCisoOverview, type CisoOverview as Overview } from "../../api/client";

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

function Trend({ data }: { data: Overview["trend"] }) {
  const max = Math.max(1, ...data.flatMap((p) => [p.opened, p.closed]));
  return (
    <div className="panel panel-p stack" style={{ gap: 12 }}>
      <div className="row">
        <span className="h2 grow">New vs remediated, by week</span>
        <span className="sub row" style={{ gap: 6 }}>
          <i style={{ width: 10, height: 10, borderRadius: 2, background: C.high, display: "inline-block" }} /> New
          <i style={{ width: 10, height: 10, borderRadius: 2, background: C.low, display: "inline-block", marginLeft: 10 }} /> Remediated
        </span>
      </div>
      <div style={{ display: "grid", gridTemplateColumns: `repeat(${data.length}, 1fr)`, gap: 8, alignItems: "end", height: 140 }}>
        {data.map((p) => (
          <div key={p.week_start} style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 6, height: "100%" }}>
            <div style={{ flex: 1, display: "flex", alignItems: "flex-end", gap: 3, width: "100%", justifyContent: "center" }}
              title={`Week of ${p.week_start}: ${p.opened} new, ${p.closed} remediated, ${p.hosts_fixed} host fixes`}>
              <div style={{ width: "36%", height: `${(p.opened / max) * 100}%`, minHeight: p.opened ? 3 : 0, background: C.high, borderRadius: 3 }} />
              <div style={{ width: "36%", height: `${(p.closed / max) * 100}%`, minHeight: p.closed ? 3 : 0, background: C.low, borderRadius: 3 }} />
            </div>
            <span className="sub num" style={{ fontSize: 10.5 }}>
              {new Date(p.week_start).toLocaleDateString(undefined, { day: "numeric", month: "short" })}
            </span>
          </div>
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
        <Kpi label="Open vulnerabilities" value={d.open_total} sub={<><span style={{ color: C.crit }}>{p.critical} critical</span> · <span style={{ color: C.high }}>{p.high} high</span></>} to="/vulnerabilities" />
        <Kpi label="Unique CVEs open" value={d.unique_cves_open} sub={`${d.new_unique_cves_this_month} new CVEs this month`} />
        <Kpi label="Overdue" value={d.overdue} tone={d.overdue ? C.crit : undefined} sub={slaPct == null ? "no deadlines yet" : `${slaPct}% within deadline · ${d.due_soon} due soon`} to="/remediation" />
        <Kpi label="Exploited in the wild" value={d.exploited_open} tone={d.exploited_open ? C.crit : undefined} sub="open, with real-world exploitation" />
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
        <Kpi label="Awaiting vendor" value={d.awaiting_vendor} sub="fix depends on the OEM" to="/remediation" />
        <Kpi label="Assets not scanned 30d" value={d.assets_stale_30d} tone={d.assets_stale_30d ? C.high : undefined} sub={`of ${d.assets_total} assets`} to="/assets" />
        <Kpi label="Last scan uncredentialed" value={d.assets_uncredentialed} tone={d.assets_uncredentialed ? C.high : undefined} sub="local checks did not run" to="/assets" />
      </div>

      <Trend data={d.trend} />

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
                <th>New (month)</th><th>Remediated (month)</th><th>Host fixes (month)</th><th>Exceptions</th><th>Vendor</th>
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
                     [r.remediated_this_month, C.low], [r.hosts_fixed_this_month, C.low], [r.exceptions, C.info], [r.awaiting_vendor]] as [number, string?][]).map(([v, tone], i) => (
                    <td key={i} className="num" style={{ textAlign: "center", color: v === 0 ? "var(--fg-4)" : tone }}>{v.toLocaleString()}</td>
                  ))}
                </tr>
              ))}
              {d.breakdown.length === 0 && <tr><td colSpan={11} className="empty">No vulnerabilities yet — upload a scan or connect Tenable.sc.</td></tr>}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
