import { useState } from "react";
import type { ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { getCisoOverview, getCrowdStrikeStatus, getScoringCoverage, listTickets, listUniqueVulnerabilities, type CisoOverview as Overview } from "../../api/client";
import { AnalyticsPanel } from "./AnalyticsPanel";
import { Icon } from "./Icon";

/**
 * Dashboard: four headline cards, the trend and the priority mix, then the top risks, the
 * lines of business and the deadlines. Breakdown and deep analytics are folded below.
 * Everything comes from /api/dashboard/ciso and the vulnerability list; nothing is sampled.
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

export function Card({ title, action, children }: { title?: string; action?: ReactNode; children: ReactNode }) {
  return (
    <section className="db-card">
      {title && (
        <header className="db-card-h">
          <h2>{title}</h2>
          {action}
        </header>
      )}
      {children}
    </section>
  );
}

function Spark({ values, color }: { values: number[]; color: string }) {
  if (values.length < 2) return null;
  const max = Math.max(1, ...values);
  const W = 96, H = 30;
  const pts = values.map((v, i) => `${(i / (values.length - 1)) * W},${H - (v / max) * (H - 3) - 1}`).join(" ");
  return (
    <svg viewBox={`0 0 ${W} ${H}`} width={W} height={H} aria-hidden="true" className="db-spark">
      <polyline points={pts} fill="none" stroke={color} strokeWidth="1.6" strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  );
}

function Kpi({ label, value, icon, color, foot, spark, to }: {
  label: string; value: ReactNode; icon: Parameters<typeof Icon>[0]["name"]; color: string;
  foot?: ReactNode; spark?: number[]; to?: string;
}) {
  const body = (
    <div className="db-kpi" style={{ ["--k" as string]: color }}>
      <div className="db-kpi-top">
        <span className="db-kpi-ic"><Icon name={icon} size={16} strokeWidth={1.8} /></span>
        <span className="db-kpi-l">{label}</span>
      </div>
      <div className="db-kpi-row">
        <span className="db-kpi-v">{value}</span>
        {spark && <Spark values={spark} color={color} />}
      </div>
      {foot && <div className="db-kpi-f">{foot}</div>}
    </div>
  );
  return to ? <Link to={to} className="db-kpi-link">{body}</Link> : body;
}

/** Opened vs fixed per week, as two soft areas. */
function TrendChart({ trend }: { trend: Overview["trend"] }) {
  const weeks = trend.slice(-12);
  if (weeks.length === 0) return <div className="db-empty">No history yet.</div>;
  const W = 640, H = 200, padL = 30, padB = 22, padT = 8;
  const max = Math.max(1, ...weeks.flatMap((w) => [w.opened, w.closed]));
  const x = (i: number) => padL + (i / Math.max(1, weeks.length - 1)) * (W - padL - 26);
  const y = (v: number) => padT + (1 - v / max) * (H - padT - padB);
  const line = (key: "opened" | "closed") => weeks.map((w, i) => `${i ? "L" : "M"}${x(i)},${y(w[key])}`).join(" ");
  const area = (key: "opened" | "closed") => `${line(key)} L${x(weeks.length - 1)},${y(0)} L${x(0)},${y(0)} Z`;
  const ticks = Array.from(new Set([0, Math.round(max / 2), max]));
  return (
    <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label="Vulnerabilities opened and fixed per week" className="db-trend">
      <defs>
        <linearGradient id="g-open" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stopColor={SIGNAL.high} stopOpacity="0.28" /><stop offset="1" stopColor={SIGNAL.high} stopOpacity="0" /></linearGradient>
        <linearGradient id="g-fix" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stopColor={SIGNAL.low} stopOpacity="0.28" /><stop offset="1" stopColor={SIGNAL.low} stopOpacity="0" /></linearGradient>
      </defs>
      {ticks.map((t) => (
        <g key={t}>
          <line x1={padL} x2={W - 8} y1={y(t)} y2={y(t)} stroke="var(--line)" strokeDasharray={t ? "3 4" : undefined} />
          <text x={padL - 8} y={y(t) + 4} textAnchor="end" className="db-axis">{t}</text>
        </g>
      ))}
      <path d={area("opened")} fill="url(#g-open)" />
      <path d={area("closed")} fill="url(#g-fix)" />
      <path d={line("opened")} fill="none" stroke={SIGNAL.high} strokeWidth="2" />
      <path d={line("closed")} fill="none" stroke={SIGNAL.low} strokeWidth="2" />
      {weeks.map((w, i) => (
        <g key={w.week_start}>
          <title>{`Week of ${new Date(w.week_start).toLocaleDateString()}: ${w.opened} opened, ${w.closed} fixed`}</title>
          <circle cx={x(i)} cy={y(w.opened)} r="2.5" fill={SIGNAL.high} />
          <circle cx={x(i)} cy={y(w.closed)} r="2.5" fill={SIGNAL.low} />
          {(i === 0 || i === weeks.length - 1 || i % 3 === 0) && (
            <text x={x(i)} y={H - 6} textAnchor="middle" className="db-axis">
              {new Date(w.week_start).toLocaleDateString(undefined, { day: "numeric", month: "short" })}
            </text>
          )}
        </g>
      ))}
    </svg>
  );
}

export function Donut({ counts }: { counts: Record<string, number> }) {
  const total = PRIORITIES.reduce((n, [k]) => n + (counts[k] ?? 0), 0);
  const R = 54, C = 2 * Math.PI * R;
  let offset = 0;
  return (
    <div className="db-donut">
      <svg viewBox="0 0 140 140" width="140" height="140" role="img" aria-label="Open vulnerabilities by priority">
        <circle cx="70" cy="70" r={R} fill="none" stroke="var(--panel-3)" strokeWidth="14" />
        {total > 0 && PRIORITIES.map(([k, , color]) => {
          const n = counts[k] ?? 0;
          if (!n) return null;
          const len = (n / total) * C;
          const el = (
            <circle key={k} cx="70" cy="70" r={R} fill="none" stroke={color} strokeWidth="14"
              strokeDasharray={`${Math.max(0, len - 2)} ${C}`} strokeDashoffset={-offset} transform="rotate(-90 70 70)" />
          );
          offset += len;
          return el;
        })}
        <text x="70" y="70" textAnchor="middle" className="db-donut-v">{fmt(total)}</text>
        <text x="70" y="88" textAnchor="middle" className="db-axis">open</text>
      </svg>
      <ul className="db-legend">
        {PRIORITIES.map(([k, label, color]) => (
          <li key={k}>
            <Link to={k === "unscored" ? "/vulnerabilities" : `/vulnerabilities?priority=${k}`}>
              <i style={{ background: color }} />
              <span>{label}</span>
              <b>{fmt(counts[k] ?? 0)}</b>
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function Ring({ pct }: { pct: number | null }) {
  const R = 34, C = 2 * Math.PI * R;
  const v = pct ?? 0;
  const color = pct == null ? SIGNAL.muted : v >= 90 ? SIGNAL.low : v >= 70 ? SIGNAL.high : SIGNAL.critical;
  return (
    <svg viewBox="0 0 84 84" width="84" height="84" role="img" aria-label={`${pct ?? 0}% on time`}>
      <circle cx="42" cy="42" r={R} fill="none" stroke="var(--panel-3)" strokeWidth="8" />
      <circle cx="42" cy="42" r={R} fill="none" stroke={color} strokeWidth="8" strokeLinecap="round"
        strokeDasharray={`${(v / 100) * C} ${C}`} transform="rotate(-90 42 42)" />
      <text x="42" y="47" textAnchor="middle" className="db-ring-v">{pct == null ? "—" : `${pct}%`}</text>
    </svg>
  );
}

export function TopRisks({ lob }: { lob?: string }) {
  const q = useQuery({
    queryKey: ["vulnerabilities", "top5", lob ?? ""],
    queryFn: () => listUniqueVulnerabilities({ lob, tab: "unresolved" }, 5, 0),
  });
  const rows = q.data?.items ?? [];
  if (rows.length === 0) return <div className="db-empty">{q.isLoading ? "Loading…" : "Nothing open."}</div>;
  return (
    <ol className="db-top">
      {rows.map((g) => {
        const color = SIGNAL[(g.priority_bucket ?? "") as keyof typeof SIGNAL] ?? SIGNAL.muted;
        return (
          <li key={g.id}>
            <Link to={`/vulnerabilities?search=${encodeURIComponent(g.vulnerability_name)}`}>
              <span className="db-score" style={{ color, background: `color-mix(in srgb, ${color} 14%, transparent)` }}>
                {g.risk_score == null ? "—" : Math.round(g.risk_score)}
              </span>
              <span className="db-top-t">
                <b title={g.vulnerability_name}>{g.vulnerability_name}</b>
                <span>{g.node_type} · {g.host_count} host{g.host_count === 1 ? "" : "s"}</span>
              </span>
            </Link>
          </li>
        );
      })}
    </ol>
  );
}

function LobBars({ rows }: { rows: Overview["breakdown"] }) {
  const top = rows.filter((r) => r.open > 0).slice(0, 6);
  const max = Math.max(1, ...top.map((r) => r.open));
  if (top.length === 0) return <div className="db-empty">No data yet.</div>;
  return (
    <ul className="db-bars">
      {top.map((r) => {
        const rest = Math.max(0, r.open - r.critical - r.high);
        return (
          <li key={r.key}>
            <div className="db-bars-l"><span title={r.key}>{r.key}</span><b>{fmt(r.open)}</b></div>
            <div className="db-bars-t" style={{ width: `${(r.open / max) * 100}%` }}>
              {r.critical > 0 && <i style={{ flexGrow: r.critical, background: SIGNAL.critical }} />}
              {r.high > 0 && <i style={{ flexGrow: r.high, background: SIGNAL.high }} />}
              {rest > 0 && <i style={{ flexGrow: rest, background: SIGNAL.info }} />}
            </div>
          </li>
        );
      })}
    </ul>
  );
}

function Meter({ parts }: { parts: [number, string][] }) {
  const total = parts.reduce((n, [v]) => n + v, 0);
  return (
    <div className="db-meter">
      {total === 0 ? <i style={{ flexGrow: 1, background: "var(--panel-3)" }} /> :
        parts.map(([v, c], i) => v > 0 && <i key={i} style={{ flexGrow: v, background: c }} />)}
    </div>
  );
}

function TicketsCard({ lob }: { lob?: string }) {
  const q = useQuery({ queryKey: ["tickets", "dash", lob ?? ""], queryFn: () => listTickets({ lob, status: "active", limit: 1 }) });
  const c = q.data?.counts ?? {};
  const rows: [string, number, string, string][] = [
    ["Open", c.open ?? 0, SIGNAL.info, "open"],
    ["In progress", c.in_progress ?? 0, SIGNAL.high, "in_progress"],
    ["Waiting on vendor", c.waiting_vendor ?? 0, "#c98bb0", "waiting_vendor"],
    ["Awaiting rescan", c.resolved ?? 0, SIGNAL.medium, "resolved"],
    ["Verified", c.verified ?? 0, SIGNAL.low, "verified"],
  ];
  return (
    <Card title="Tickets" action={<Link className="db-more" to="/tickets">Open tickets</Link>}>
      <Meter parts={rows.map(([, n, col]) => [n, col])} />
      <ul className="db-list">
        {rows.map(([label, n, col]) => (
          <li key={label}><i style={{ background: col }} /><span>{label}</span><b>{fmt(n)}</b></li>
        ))}
      </ul>
      {(c.active ?? 0) + (c.verified ?? 0) + (c.resolved ?? 0) === 0 && (
        <div className="sub" style={{ marginTop: 8 }}>No tickets yet. Select vulnerabilities and choose <b>Raise ticket</b>.</div>
      )}
    </Card>
  );
}

function IntelCard() {
  const cov = useQuery({ queryKey: ["scoring-coverage"], queryFn: getScoringCoverage });
  const cs = useQuery({ queryKey: ["crowdstrike-status"], queryFn: getCrowdStrikeStatus });
  const c = cov.data;
  const sync = cs.data?.sync;
  const down = (c?.public_sources ?? []).filter((x) => !x.reachable).length;
  return (
    <Card title="Threat intel" action={<Link className="db-more" to="/settings">Sources</Link>}>
      <Meter parts={[[c?.by_source.crowdstrike ?? 0, SIGNAL.info], [c?.by_source.public ?? 0, "#8b94a3"], [c?.unscored ?? 0, SIGNAL.muted]]} />
      <ul className="db-list">
        <li><i style={{ background: SIGNAL.info }} /><span>Rated by CrowdStrike</span><b>{fmt(c?.by_source.crowdstrike)}</b></li>
        <li><i style={{ background: "#8b94a3" }} /><span>Public rating</span><b>{fmt(c?.by_source.public)}</b></li>
        <li><i style={{ background: SIGNAL.muted }} /><span>Not scored yet</span><b>{fmt(c?.unscored)}</b></li>
        <li><i style={{ background: "transparent" }} /><span>Last CrowdStrike sync</span>
          <b>{sync?.finished_at ? new Date(sync.finished_at).toLocaleDateString() : cs.data?.configured ? "never" : "not connected"}</b></li>
        {down > 0 && <li><i style={{ background: SIGNAL.critical }} /><span>Public sources unreachable</span><b>{down}</b></li>}
      </ul>
    </Card>
  );
}

const DIMS = ["lob", "node_type", "oem_vendor"];

function Breakdown({ d, by, setBy }: { d: Overview; by: string; setBy: (v: string) => void }) {
  const primary = d.dimensions.filter((x) => DIMS.includes(x.key));
  const more = d.dimensions.filter((x) => !DIMS.includes(x.key));
  const label = d.dimensions.find((x) => x.key === d.dimension)?.label ?? "";
  return (
    <>
      <div className="row wrap" style={{ gap: 10, margin: "12px 0" }}>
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
      </div>
      <div className="tscroll" style={{ maxHeight: 420 }}>
        <table>
          <thead>
            <tr>
              <th style={{ textAlign: "left" }}>{label}</th>
              <th>Open</th><th>Critical</th><th>High</th><th>Overdue</th><th>New (month)</th><th>Fixed (month)</th><th>Exceptions</th>
            </tr>
          </thead>
          <tbody>
            {d.breakdown.map((r) => (
              <tr key={r.key}>
                <td style={{ fontWeight: 500 }}>{r.key}</td>
                {[r.open, r.critical, r.high, r.overdue, r.new_this_month, r.remediated_this_month, r.exceptions].map((v, i) => (
                  <td key={i} className="num" style={{ textAlign: "center", color: v ? (i === 1 || i === 3 ? SIGNAL.critical : i === 2 ? SIGNAL.high : undefined) : "var(--fg-4)" }}>{fmt(v)}</td>
                ))}
              </tr>
            ))}
            {d.breakdown.length === 0 && <tr><td colSpan={8} className="empty">Upload a scan to see the breakdown.</td></tr>}
          </tbody>
        </table>
      </div>
    </>
  );
}

export function CisoOverview({ lob }: { lob?: string }) {
  const [by, setBy] = useState("lob");
  const query = useQuery({ queryKey: ["ciso", by, lob ?? ""], queryFn: () => getCisoOverview(by, lob) });
  const d = query.data;
  if (!d) return <div className="db-card sub">{query.isError ? "Could not load the dashboard." : "Loading…"}</div>;

  const p = d.open_by_priority;
  const critHigh = (p.critical ?? 0) + (p.high ?? 0);
  const slaTotal = d.overdue + d.within_sla;
  const slaPct = slaTotal > 0 ? Math.round((d.within_sla / slaTotal) * 100) : null;
  const opened = d.trend.slice(-12).map((w) => w.opened);
  const closed = d.trend.slice(-12).map((w) => w.closed);

  return (
    <div className="db">
      <div className="db-kpis">
        <Kpi label="Open vulnerabilities" value={fmt(d.open_total)} icon="alertc" color={SIGNAL.info} spark={opened}
          foot={<>{fmt(d.open_instances)} findings · {fmt(d.unique_cves_open)} CVEs</>} to="/vulnerabilities" />
        <Kpi label="Critical & high" value={fmt(critHigh)} icon="shield" color={SIGNAL.critical}
          foot={<><b style={{ color: SIGNAL.critical }}>{fmt(d.exploited_open)}</b> exploited in the wild</>} to="/vulnerabilities?priority=critical" />
        <Kpi label="Overdue" value={fmt(d.overdue)} icon="clock" color={d.overdue ? SIGNAL.critical : SIGNAL.low}
          foot={<>{fmt(d.due_soon)} due soon</>} to="/remediation" />
        <Kpi label="Fixed this month" value={fmt(d.remediated_this_month)} icon="check" color={SIGNAL.low} spark={closed}
          foot={<>{fmt(d.new_this_month)} new this month</>} />
      </div>

      <div className="db-row db-row-2">
        <Card title="Opened vs fixed" action={
          <span className="db-key"><i style={{ background: SIGNAL.high }} />Opened <i style={{ background: SIGNAL.low }} />Fixed</span>
        }>
          <TrendChart trend={d.trend} />
        </Card>
        <Card title="By priority">
          <Donut counts={p} />
        </Card>
      </div>

      <div className="db-row db-row-3">
        <Card title="Top risks" action={<Link className="db-more" to="/vulnerabilities">View all</Link>}>
          <TopRisks lob={lob} />
        </Card>
        <Card title="Where it sits" action={
          <span className="db-seg">
            {([["lob", "LOB"], ["node_type", "Node type"], ["oem_vendor", "OEM"]] as [string, string][]).map(([k, l]) => (
              <button key={k} aria-pressed={by === k} onClick={() => setBy(k)}>{l}</button>
            ))}
          </span>
        }>
          <LobBars rows={d.breakdown} />
          <div className="db-key" style={{ marginTop: 12 }}>
            <i style={{ background: SIGNAL.critical, marginLeft: 0 }} />Critical <i style={{ background: SIGNAL.high }} />High <i style={{ background: SIGNAL.info }} />Other
          </div>
        </Card>
        <Card title="Remediation" action={<Link className="db-more" to="/remediation">Deadlines</Link>}>
          <div className="db-sla">
            <Ring pct={slaPct} />
            <dl>
              <div><dt>On time</dt><dd>{slaPct == null ? "—" : `${slaPct}%`}</dd></div>
              <div><dt>Overdue</dt><dd style={{ color: d.overdue ? SIGNAL.critical : undefined }}>{fmt(d.overdue)}</dd></div>
              <div><dt>Mean time to fix</dt><dd>{d.mean_days_to_close == null ? "—" : `${d.mean_days_to_close} d`}</dd></div>
              <div><dt>Exceptions</dt><dd>{fmt(d.exception_records)}</dd></div>
            </dl>
          </div>
        </Card>
      </div>

      <div className="db-row db-row-2b">
        <TicketsCard lob={lob} />
        <IntelCard />
      </div>

      <details className="db-card db-fold">
        <summary>Full breakdown table</summary>
        <Breakdown d={d} by={by} setBy={setBy} />
      </details>
      <details className="db-card db-fold">
        <summary>Explore trends</summary>
        <div style={{ paddingTop: 12 }}><AnalyticsPanel lob={lob} /></div>
      </details>
    </div>
  );
}

/** For the LOB drawer: open vulnerabilities by priority as one strip. */
export function ExposureStrip({ counts, onPick }: { counts: Record<string, number>; onPick: (p: string) => string }) {
  const total = PRIORITIES.reduce((n, [k]) => n + (counts[k] ?? 0), 0);
  if (total === 0) return <div className="db-empty">No open vulnerabilities.</div>;
  return (
    <div className="pb-strip" role="list" aria-label="Open vulnerabilities by priority">
      {PRIORITIES.map(([k, label, color]) => {
        const n = counts[k] ?? 0;
        if (!n) return null;
        return (
          <Link role="listitem" key={k} to={onPick(k)} className="pb-seg" title={`${label}: ${n.toLocaleString()}`}
            style={{ flexGrow: Math.max(n / total, 0.06), ["--seg" as string]: color }}>
            <span className="pb-seg-n num">{fmt(n)}</span>
            <span className="pb-seg-l">{label}</span>
          </Link>
        );
      })}
    </div>
  );
}
