import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Icon } from "./Icon";
import {
  getAnalytics,
  getAnalyticsOptions,
  type AnalyticsMeasure,
  type AnalyticsQuery,
  type AnalyticsResult,
  type AnalyticsSplit,
  type AnalyticsUnit,
} from "../../api/client";

/**
 * Analytics — open / new / remediated over any period, counted as total vulnerabilities
 * (every host), unique vulnerabilities, or unique CVEs; filtered by category and split into
 * series; drawn as bars, stacked bars, lines, areas or a table.
 */

const MEASURES: [AnalyticsMeasure, string][] = [["new", "New"], ["remediated", "Remediated"], ["open", "Open"]];
const UNITS: [AnalyticsUnit, string, string][] = [
  ["vulnerabilities", "Total vulnerabilities", "every vulnerability on every host"],
  ["unique", "Unique vulnerabilities", "after dedup"],
  ["cves", "Unique CVEs", "findings without a CVE not counted"],
];
const SPLITS: [AnalyticsSplit, string][] = [
  ["none", "No split"], ["priority", "Priority"], ["status", "Status"], ["lob", "LOB"], ["oem_vendor", "OEM"], ["node_type", "Node type"],
];
type Chart = "bar" | "stacked" | "line" | "area" | "table";
const CHARTS: [Chart, string][] = [["bar", "Bars"], ["stacked", "Stacked"], ["line", "Line"], ["area", "Area"], ["table", "Table"]];

// Muted, distinguishable series colours in the same family as the dashboard's signal palette.
const PALETTE = ["#7f9ec6", "#c98bb0", "#5fae86", "#dfa13a", "#9a8fd0", "#5fb3ad", "#d98552", "#e5644e", "#8b94a3", "#b7a35c"];
const PRIORITY_COLOR: Record<string, string> = { critical: "#e5644e", high: "#dfa13a", medium: "#c8b45a", low: "#5fae86", unscored: "#59606b" };
const MEASURE_COLOR: Record<AnalyticsMeasure, string> = { new: "#dfa13a", remediated: "#5fae86", open: "#7f9ec6" };

const iso = (d: Date) => d.toISOString().slice(0, 10);
const addDays = (d: Date, n: number) => new Date(d.getTime() + n * 86400000);

type Preset = "7d" | "30d" | "this_month" | "last_month" | "90d" | "180d" | "365d" | "custom";
const PRESETS: [Preset, string][] = [
  ["7d", "Last 7 days"], ["30d", "Last 30 days"], ["this_month", "This month"], ["last_month", "Last month"],
  ["90d", "Last 3 months"], ["180d", "Last 6 months"], ["365d", "Last 12 months"], ["custom", "Custom range"],
];

function presetRange(p: Preset): [string, string] {
  const today = new Date();
  const t = new Date(Date.UTC(today.getFullYear(), today.getMonth(), today.getDate()));
  switch (p) {
    case "7d": return [iso(addDays(t, -6)), iso(t)];
    case "30d": return [iso(addDays(t, -29)), iso(t)];
    case "this_month": return [iso(new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth(), 1))), iso(t)];
    case "last_month": {
      const first = new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth() - 1, 1));
      const last = new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth(), 0));
      return [iso(first), iso(last)];
    }
    case "90d": return [iso(addDays(t, -89)), iso(t)];
    case "180d": return [iso(addDays(t, -179)), iso(t)];
    case "365d": return [iso(addDays(t, -364)), iso(t)];
    default: return [iso(addDays(t, -29)), iso(t)];
  }
}

/** A dropdown of checkboxes - one per category filter. */
function MultiSelect({ label, options, value, onChange }: {
  label: string; options: { value: string; label: string }[]; value: string[]; onChange: (v: string[]) => void;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => { if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);
  const text = value.length === 0 ? "All" : value.length === 1 ? (options.find((o) => o.value === value[0])?.label ?? value[0]) : `${value.length} selected`;
  return (
    <div ref={ref} style={{ position: "relative" }}>
      <button type="button" className={`picker ${value.length ? "on" : ""}`} onClick={() => setOpen((o) => !o)} aria-expanded={open}>
        <span className="sub" style={{ color: "inherit", opacity: 0.75 }}>{label}:</span> {text}
        <Icon name="chevD" size={13} />
      </button>
      {open && (
        <div className="popover">
          <div className="row" style={{ padding: "4px 6px 8px" }}>
            <button type="button" className="sub" onClick={() => onChange(options.map((o) => o.value))}>All</button>
            <button type="button" className="sub right" onClick={() => onChange([])}>Clear</button>
          </div>
          <div style={{ maxHeight: 260, overflow: "auto" }}>
            {options.map((o) => (
              <label key={o.value} className="checkrow">
                <input type="checkbox" checked={value.includes(o.value)}
                  onChange={(e) => onChange(e.target.checked ? [...value, o.value] : value.filter((v) => v !== o.value))} />
                <span>{o.label}</span>
              </label>
            ))}
            {options.length === 0 && <div className="sub" style={{ padding: 8 }}>No values</div>}
          </div>
        </div>
      )}
    </div>
  );
}

function periodLabel(start: string, interval: string): string {
  const d = new Date(start + "T00:00:00Z");
  if (interval === "month") return d.toLocaleDateString(undefined, { month: "short", year: "2-digit", timeZone: "UTC" });
  return d.toLocaleDateString(undefined, { day: "numeric", month: "short", timeZone: "UTC" });
}

function ChartView({ data, chart, colors }: { data: AnalyticsResult; chart: Chart; colors: Record<string, string> }) {
  const [hover, setHover] = useState<number | null>(null);
  const keys = data.series_keys.length ? data.series_keys : ["All"];
  const W = 1000, H = 260, L = 44, R = 12, T = 12, B = 34;
  const n = data.points.length;
  const stacked = chart === "stacked" || (chart === "area" && keys.length > 1);
  const maxVal = Math.max(1, ...data.points.map((p) => (stacked ? p.total : Math.max(0, ...keys.map((k) => p.values[k] ?? 0)))));
  // Whole-number ticks: four equal steps, each a "round" size (1, 2, 5 x 10^n).
  const step = (() => {
    const raw = Math.max(1, maxVal / 4);
    const m = Math.pow(10, Math.floor(Math.log10(raw)));
    return [1, 2, 5, 10].map((f) => f * m).find((v) => v >= raw) ?? raw;
  })();
  const nice = step * 4;
  const x0 = (i: number) => L + ((W - L - R) * i) / n;
  const bw = (W - L - R) / n;
  const y = (v: number) => T + (H - T - B) * (1 - v / nice);
  const ticks = [0, 1, 2, 3, 4].map((i) => i * step);
  const labelEvery = Math.max(1, Math.ceil(n / 12));

  return (
    <div style={{ position: "relative" }}>
      <svg viewBox={`0 0 ${W} ${H}`} style={{ width: "100%", height: 280 }} onMouseLeave={() => setHover(null)}>
        {ticks.map((t) => (
          <g key={t}>
            <line x1={L} x2={W - R} y1={y(t)} y2={y(t)} stroke="var(--line)" strokeWidth={1} />
            <text x={L - 8} y={y(t) + 4} textAnchor="end" fontSize={11} fill="var(--fg-3)">{t}</text>
          </g>
        ))}
        {data.points.map((p, i) => (
          i % labelEvery === 0 && (
            <text key={p.period_start} x={x0(i) + bw / 2} y={H - 12} textAnchor="middle" fontSize={11} fill="var(--fg-3)">
              {periodLabel(p.period_start, data.interval)}
            </text>
          )
        ))}
        {(chart === "bar" || chart === "stacked") && data.points.map((p, i) => {
          if (chart === "stacked") {
            let acc = 0;
            return keys.map((k) => {
              const v = p.values[k] ?? 0;
              const yTop = y(acc + v), yBot = y(acc);
              acc += v;
              return v > 0 ? <rect key={k} x={x0(i) + bw * 0.15} width={bw * 0.7} y={yTop} height={Math.max(0, yBot - yTop)} fill={colors[k]} rx={2} /> : null;
            });
          }
          const w = (bw * 0.75) / keys.length;
          return keys.map((k, j) => {
            const v = p.values[k] ?? 0;
            return v > 0 ? <rect key={k} x={x0(i) + bw * 0.125 + j * w} width={Math.max(1, w - 1)} y={y(v)} height={y(0) - y(v)} fill={colors[k]} rx={2} /> : null;
          });
        })}
        {(chart === "line" || chart === "area") && (() => {
          const cum = data.points.map(() => 0);
          return keys.map((k) => {
            const pts = data.points.map((p, i) => {
              const base = stacked ? cum[i] : 0;
              const v = (p.values[k] ?? 0) + base;
              return { x: x0(i) + bw / 2, y: y(v), yb: y(base) };
            });
            if (stacked) data.points.forEach((p, i) => { cum[i] += p.values[k] ?? 0; });
            const line = pts.map((pt, i) => `${i ? "L" : "M"}${pt.x},${pt.y}`).join(" ");
            const area = `${line} ${pts.slice().reverse().map((pt) => `L${pt.x},${pt.yb}`).join(" ")} Z`;
            return (
              <g key={k}>
                {chart === "area" && <path d={area} fill={colors[k]} opacity={0.28} />}
                <path d={line} fill="none" stroke={colors[k]} strokeWidth={2.2} />
                {pts.map((pt, i) => <circle key={i} cx={pt.x} cy={pt.y} r={hover === i ? 4 : 2.5} fill={colors[k]} />)}
              </g>
            );
          });
        })()}
        {data.points.map((p, i) => (
          <rect key={p.period_start} x={x0(i)} y={T} width={bw} height={H - T - B} fill={hover === i ? "rgba(255,255,255,0.05)" : "transparent"}
            onMouseEnter={() => setHover(i)} />
        ))}
      </svg>
      {hover !== null && data.points[hover] && (
        <div className="tooltip" style={{ left: `${Math.min(80, ((x0(hover) + bw) / W) * 100)}%` }}>
          <b>{data.points[hover].period_start}{data.points[hover].period_end !== data.points[hover].period_start ? ` → ${data.points[hover].period_end}` : ""}</b>
          {keys.map((k) => (
            <div key={k} className="row" style={{ gap: 8 }}>
              <i style={{ width: 8, height: 8, borderRadius: 2, background: colors[k], display: "inline-block" }} />
              <span className="grow">{k}</span>
              <b className="num">{data.points[hover].values[k] ?? 0}</b>
            </div>
          ))}
          {keys.length > 1 && <div className="row" style={{ borderTop: "1px solid var(--line)", marginTop: 4, paddingTop: 4 }}><span className="grow">Total</span><b className="num">{data.points[hover].total}</b></div>}
        </div>
      )}
    </div>
  );
}

function TableView({ data }: { data: AnalyticsResult }) {
  const keys = data.series_keys.length ? data.series_keys : ["All"];
  return (
    <div className="tscroll" style={{ maxHeight: 320, minHeight: 0, border: "1px solid var(--line)", borderRadius: 10 }}>
      <table>
        <thead><tr><th style={{ textAlign: "left" }}>Period</th>{keys.map((k) => <th key={k}>{k}</th>)}{keys.length > 1 && <th>Total</th>}</tr></thead>
        <tbody>
          {data.points.map((p) => (
            <tr key={p.period_start}>
              <td className="num" style={{ padding: "7px 14px" }}>{p.period_start}{p.period_end !== p.period_start ? ` → ${p.period_end}` : ""}</td>
              {keys.map((k) => <td key={k} className="num" style={{ textAlign: "center" }}>{p.values[k] ?? 0}</td>)}
              {keys.length > 1 && <td className="num" style={{ textAlign: "center", fontWeight: 600 }}>{p.total}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function downloadCsv(data: AnalyticsResult) {
  const keys = data.series_keys.length ? data.series_keys : ["All"];
  const rows = [["period_start", "period_end", ...keys, "total"], ...data.points.map((p) => [p.period_start, p.period_end, ...keys.map((k) => String(p.values[k] ?? 0)), String(p.total)])];
  const blob = new Blob([rows.map((r) => r.map((c) => `"${c.replace(/"/g, '""')}"`).join(",")).join("\n")], { type: "text/csv" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `vulnerabilities-${data.measure}-${data.unit}-${data.date_from}-to-${data.date_to}.csv`;
  a.click();
  URL.revokeObjectURL(a.href);
}

export function AnalyticsPanel({ lob }: { lob?: string }) {
  const [measure, setMeasure] = useState<AnalyticsMeasure>("new");
  const [unit, setUnit] = useState<AnalyticsUnit>("vulnerabilities");
  const [preset, setPreset] = useState<Preset>("90d");
  const [range, setRange] = useState<[string, string]>(presetRange("90d"));
  const [interval, setInterval] = useState<AnalyticsQuery["interval"]>("auto");
  const [split, setSplit] = useState<AnalyticsSplit>("none");
  const [chart, setChart] = useState<Chart>("bar");
  const [filters, setFilters] = useState<{ priority: string[]; status: string[]; lob: string[]; oem_vendor: string[]; node_type: string[] }>({ priority: [], status: [], lob: [], oem_vendor: [], node_type: [] });

  const optionsQuery = useQuery({ queryKey: ["analytics-options"], queryFn: getAnalyticsOptions });
  const opts = optionsQuery.data;
  const lobFilter = lob ? [lob] : filters.lob;
  const q: AnalyticsQuery = { measure, unit, date_from: range[0], date_to: range[1], interval, split_by: split, ...filters, lob: lobFilter };
  const query = useQuery({ queryKey: ["analytics", q], queryFn: () => getAnalytics(q), placeholderData: (prev) => prev });
  const data = query.data;

  const colors = useMemo(() => {
    const out: Record<string, string> = {};
    (data?.series_keys.length ? data.series_keys : ["All"]).forEach((k, i) => {
      out[k] = split === "priority" ? (PRIORITY_COLOR[k] ?? PALETTE[i % PALETTE.length]) : split === "none" ? MEASURE_COLOR[measure] : PALETTE[i % PALETTE.length];
    });
    return out;
  }, [data, split, measure]);

  const setF = (key: keyof typeof filters) => (v: string[]) => setFilters({ ...filters, [key]: v });
  const activeFilters = Object.values(filters).reduce((n, v) => n + v.length, 0);
  const mLabel = MEASURES.find((m) => m[0] === measure)![1];

  return (
    <div className="stack" style={{ gap: 14 }}>
      <div className="row wrap" style={{ gap: 10 }}>
        <div className="seg">{MEASURES.map(([k, l]) => <button key={k} aria-pressed={measure === k} onClick={() => setMeasure(k)}>{l}</button>)}</div>
        <select className="input input-sm" style={{ width: 170 }} aria-label="Period" value={preset}
          onChange={(e) => { const p = e.target.value as Preset; setPreset(p); if (p !== "custom") setRange(presetRange(p)); }}>
          {PRESETS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
        </select>
        <input className="input input-sm" type="date" aria-label="From" value={range[0]} max={range[1]}
          onChange={(e) => { setPreset("custom"); setRange([e.target.value, range[1]]); }} style={{ width: 150 }} />
        <span className="sub">to</span>
        <input className="input input-sm" type="date" aria-label="To" value={range[1]} min={range[0]}
          onChange={(e) => { setPreset("custom"); setRange([range[0], e.target.value]); }} style={{ width: 150 }} />
        <select className="input input-sm" style={{ width: 120 }} aria-label="Interval" value={interval} onChange={(e) => setInterval(e.target.value as AnalyticsQuery["interval"])}>
          <option value="auto">Auto</option><option value="day">Daily</option><option value="week">Weekly</option><option value="month">Monthly</option>
        </select>
      </div>

      <div className="grid3">
        {UNITS.map(([k, l, hint]) => (
          <button key={k} type="button" className={`unitcard ${unit === k ? "on" : ""}`} onClick={() => setUnit(k)}>
            <span className="unit-l">{l}</span>
            <b className="num" style={{ color: unit === k ? MEASURE_COLOR[measure] : undefined }}>{data ? data.totals[k].toLocaleString() : "—"}</b>
            <span className="sub" title={`${mLabel}, ${measure === "open" ? `on ${range[1]}` : `${range[0]} to ${range[1]}`}`}>{hint}</span>
          </button>
        ))}
      </div>

      <div className="row wrap" style={{ gap: 8 }}>
        <span className="sub">Filter</span>
        <MultiSelect label="Priority" options={(opts?.priority ?? []).map((p) => ({ value: p, label: p[0].toUpperCase() + p.slice(1) }))} value={filters.priority} onChange={setF("priority")} />
        <MultiSelect label="Status" options={opts?.status ?? []} value={filters.status} onChange={setF("status")} />
        {!lob && <MultiSelect label="LOB" options={(opts?.lob ?? []).map((v) => ({ value: v, label: v }))} value={filters.lob} onChange={setF("lob")} />}
        <MultiSelect label="OEM" options={(opts?.oem_vendor ?? []).map((v) => ({ value: v, label: v }))} value={filters.oem_vendor} onChange={setF("oem_vendor")} />
        <MultiSelect label="Node type" options={(opts?.node_type ?? []).map((v) => ({ value: v, label: v }))} value={filters.node_type} onChange={setF("node_type")} />
        {activeFilters > 0 && <button className="sub" style={{ textDecoration: "underline" }} onClick={() => setFilters({ priority: [], status: [], lob: [], oem_vendor: [], node_type: [] })}>Clear</button>}
        <span className="right" />
        <select className="input input-sm" style={{ width: 130 }} aria-label="Split by" value={split} onChange={(e) => setSplit(e.target.value as AnalyticsSplit)}>
          {SPLITS.map(([k, l]) => <option key={k} value={k}>{k === "none" ? l : `By ${l}`}</option>)}
        </select>
        <div className="seg">{CHARTS.map(([k, l]) => <button key={k} aria-pressed={chart === k} onClick={() => setChart(k)}>{l}</button>)}</div>
        <button className="btn btn-ghost btn-sm" disabled={!data} onClick={() => data && downloadCsv(data)} title="Download the series as CSV"><Icon name="ext" size={13} /> CSV</button>
      </div>

      {query.isError && <div className="sub" style={{ color: "#fca5a5" }}>{(query.error as any)?.response?.data?.detail ?? "Could not load"}</div>}
      {data && (chart === "table" ? <TableView data={data} /> : <ChartView data={data} chart={chart} colors={colors} />)}
      {data && split !== "none" && chart !== "table" && (
        <div className="row wrap" style={{ gap: 14 }}>
          {data.series_keys.map((k) => (
            <span key={k} className="sub row" style={{ gap: 6 }}>
              <i style={{ width: 9, height: 9, borderRadius: 2, background: colors[k], display: "inline-block" }} />
              {k} <b className="num" style={{ color: "var(--fg)" }}>{data.by_series[k] ?? 0}</b>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
