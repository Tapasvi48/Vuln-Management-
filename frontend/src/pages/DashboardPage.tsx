import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { Icon, type IconName } from "../components/uvm/Icon";
import { DonutChart, type DonutSlice } from "../components/charts/DonutChart";
import { RankedBarChart } from "../components/charts/RankedBarChart";
import { useChartTokens, humanizeValue } from "../components/charts/chartTokens";
import {
  getReprioritizeStatus,
  getDashboardActivity,
  getDashboardDimension,
  getDashboardMetrics,
  listDashboardDimensions,
  type CountBucket,
  type DashboardActivity,
  type DashboardMetrics,
  type DimensionBreakdown,
  type DimensionOption,
  type DimensionRow,
  type ReprioritizeStatus,
} from "../api/client";

/**
 * Home — the standing posture of the estate, then what changed in it.
 *
 * The page answers four questions in the order an analyst asks them:
 *   1. How much is open, and how much has actually been fixed?      (KPI row)
 *   2. What is the open work made of?                               (severity / progress donuts)
 *   3. Who is carrying it?                                          (LOB roll-up)
 *   4. Slice that by anything the inventory knows - OEM, MSP, node
 *      type, or any mapped template field.                          (breakdown explorer)
 * "What's changed?" stays at the bottom because a delta is only readable once you know the
 * standing total it moved.
 *
 * Standing numbers come from GET /api/dashboard/metrics and GET /api/dashboard/dimension;
 * the trailing-window deltas still come from GET /api/dashboard/activity. "Open" means any
 * group whose solution_status is not `resolved`, and open + remediated always equals the
 * total, so no panel can leave the reader hunting for the remainder.
 */

type Stat = { icon: IconName; sq: string; value: string; label: string; breakdown?: string };
const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"] as const;

const RANGES: { label: string; days: number }[] = [
  { label: "7 days", days: 7 },
  { label: "30 days", days: 30 },
  { label: "90 days", days: 90 },
  { label: "6 months", days: 180 },
  { label: "1 year", days: 365 },
];

/** The metric the breakdown explorer ranks by. Each is a real column on DimensionRow, so
 *  switching measure re-sorts the same rows rather than refetching a different question. */
const MEASURES = [
  { key: "open", label: "Open vulnerabilities" },
  { key: "open_critical", label: "Open critical" },
  { key: "open_high", label: "Open high" },
  { key: "remediated", label: "Remediated" },
  { key: "total", label: "Total (open + remediated)" },
] as const;
type MeasureKey = (typeof MEASURES)[number]["key"];

/** "3 critical · 2 high · 4 medium" — omits severities with no groups in the window. */
function severityBreakdown(buckets: CountBucket[] | undefined): string | undefined {
  if (!buckets) return undefined;
  const byKey = new Map(buckets.map((b) => [b.key, b.count]));
  const parts = SEVERITY_ORDER.filter((sev) => (byKey.get(sev) ?? 0) > 0).map(
    (sev) => `${(byKey.get(sev) ?? 0).toLocaleString()} ${sev}`
  );
  return parts.length ? parts.join(" · ") : undefined;
}

function num(n: number | undefined | null): string {
  return typeof n === "number" ? n.toLocaleString() : "—";
}

function StatRows({ rows }: { rows: Stat[] }) {
  return (
    <>
      {rows.map((s) => (
        <div className="statrow" key={s.label}>
          <span className={`sq ${s.sq}`}>
            <Icon name={s.icon} size={19} strokeWidth={1.9} />
          </span>
          <div>
            <div className="v">{s.value}</div>
            <div className="k2">{s.label}</div>
            {s.breakdown && <div className="brk">{s.breakdown}</div>}
          </div>
        </div>
      ))}
    </>
  );
}

function Kpi({
  value,
  label,
  sub,
  icon,
  badge,
  /** A name, not a count. Names run long, so they get a smaller size and room to wrap -
   *  38px is sized for four digits, and "Core Network" at that size swamps the row. */
  isText = false,
}: {
  value: string;
  label: string;
  sub?: string;
  icon: IconName;
  badge: string;
  isText?: boolean;
}) {
  return (
    <div className="kpi">
      <div
        className="num"
        style={
          isText
            ? { fontSize: 24, lineHeight: 1.2, paddingRight: 46 }
            : { fontVariantNumeric: "tabular-nums" }
        }
        title={isText ? value : undefined}
      >
        {value}
      </div>
      <div className="lab">{label}</div>
      {sub && <div className="sub">{sub}</div>}
      <span className={`badge ${badge}`} aria-hidden>
        <Icon name={icon} size={18} strokeWidth={1.9} />
      </span>
    </div>
  );
}

function PanelHead({
  id,
  title,
  hint,
  children,
}: {
  id?: string;
  title: string;
  hint?: string;
  children?: React.ReactNode;
}) {
  return (
    <div className="phead">
      <h2 id={id}>{title}</h2>
      {hint && (
        <span className="muted" style={{ fontSize: 12 }}>
          {hint}
        </span>
      )}
      {children && <span className="r">{children}</span>}
    </div>
  );
}

/**
 * A LOB/OEM/MSP row: name, its open-vs-remediated meter, and the numbers behind it.
 *
 * The meter is the one visual per row because "is this getting better" is answered faster
 * by a filled proportion than by two figures the reader has to divide in their head.
 */
function BreakdownRows({
  rows,
  emptyMessage,
  onSelect,
  runInfo = null,
}: {
  rows: DimensionRow[];
  emptyMessage: string;
  onSelect?: (row: DimensionRow) => void;
  /** The LOB currently being prioritized and its progress, so its row shows it live.
   *  Only meaningful for the LOB table; other breakdowns pass null. */
  runInfo?: { lob: string | null; done: number; total: number } | null;
}) {
  const tokens = useChartTokens();
  if (rows.length === 0) return <div className="empty">{emptyMessage}</div>;

  return (
    <div className="tscroll" style={{ minHeight: 0, maxHeight: 340 }}>
      <table>
        <thead>
          <tr>
            <th>Name</th>
            <th style={{ width: 160 }}>Open vs remediated</th>
            <th style={{ width: 74, textAlign: "right" }}>Open</th>
            <th style={{ width: 74, textAlign: "right" }}>Critical</th>
            <th style={{ width: 62, textAlign: "right" }}>High</th>
            <th style={{ width: 92, textAlign: "right" }}>Remediated</th>
            <th style={{ width: 108, textAlign: "right" }}>AI scored</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => {
            const done = row.total === 0 ? 0 : (row.remediated / row.total) * 100;
            return (
              <tr
                key={row.key}
                className={onSelect ? "clickable" : undefined}
                onClick={onSelect ? () => onSelect(row) : undefined}
              >
                <td>
                  <span className="cellname">
                    <span className="t">{humanizeValue(row.key)}</span>
                  </span>
                </td>
                <td>
                  <div
                    className="meter"
                    role="img"
                    aria-label={`${row.remediated} of ${row.total} remediated`}
                  >
                    <i
                      style={{
                        width: `${done}%`,
                        background: tokens.statusColor("solution_status", "resolved"),
                      }}
                    />
                    <i
                      style={{
                        width: `${100 - done}%`,
                        background: tokens.severityColor(
                          row.open_critical > 0 ? "critical" : row.open_high > 0 ? "high" : "medium"
                        ),
                      }}
                    />
                  </div>
                </td>
                <td style={{ textAlign: "right", fontVariantNumeric: "tabular-nums" }}>
                  {num(row.open)}
                </td>
                <td style={{ textAlign: "right", fontVariantNumeric: "tabular-nums" }}>
                  {row.open_critical > 0 ? (
                    <span className="pill s-crit">{row.open_critical}</span>
                  ) : (
                    <span className="dash">—</span>
                  )}
                </td>
                <td style={{ textAlign: "right", fontVariantNumeric: "tabular-nums" }}>
                  {row.open_high > 0 ? (
                    <span className="pill s-high">{row.open_high}</span>
                  ) : (
                    <span className="dash">—</span>
                  )}
                </td>
                <td style={{ textAlign: "right", fontVariantNumeric: "tabular-nums" }}>
                  {num(row.remediated)}
                </td>
                {/* The deterministic score always covers 100%, so "scored" would read as
                    complete everywhere. This is the honest measure of how much has been
                    through the full pipeline including the model. While a run is in flight for
                    THIS LOB, the cell shows live progress instead of the last count. */}
                <td style={{ textAlign: "right", fontVariantNumeric: "tabular-nums" }}>
                  {runInfo && runInfo.lob === row.key ? (
                    <span className="tagline t-info" style={{ fontSize: 11 }}>
                      prioritizing {runInfo.done}/{runInfo.total}
                    </span>
                  ) : (
                    <>
                      <span
                        style={{
                          color:
                            row.ai_scored === 0
                              ? "#f87171"
                              : row.ai_scored < row.total
                                ? "#facc15"
                                : "#4ade80",
                        }}
                      >
                        {num(row.ai_scored)}
                      </span>
                      <span className="muted"> / {num(row.total)}</span>
                    </>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function DashboardPage() {
  const navigate = useNavigate();
  const tokens = useChartTokens();
  const [query, setQuery] = useState("");
  const [days, setDays] = useState(7);
  const [dimension, setDimension] = useState<string | null>(null);
  const [measure, setMeasure] = useState<MeasureKey>("open");

  const activityQuery = useQuery({
    queryKey: ["dashboard-activity", days],
    queryFn: () => getDashboardActivity(days),
  });
  const metricsQuery = useQuery({
    queryKey: ["dashboard-metrics"],
    queryFn: () => getDashboardMetrics(),
  });
  const dimensionsQuery = useQuery({
    queryKey: ["dashboard-dimensions"],
    queryFn: listDashboardDimensions,
  });

  // @tanstack/react-query 5.101 types use NoInfer, which the pinned TS 5.2.2 can't resolve,
  // so under skipLibCheck useQuery().data is `any`. Pin each one explicitly.
  const act = (activityQuery.data ?? null) as DashboardActivity | null;
  const m = (metricsQuery.data ?? null) as DashboardMetrics | null;
  const dimensions = (dimensionsQuery.data ?? []) as DimensionOption[];

  // Default the explorer to OEM when the inventory has one, else the first offered field —
  // OEM is the slice most reports lead with, and picking it for the user beats an empty panel.
  const activeDimension =
    dimension ??
    dimensions.find((d) => d.field_key === "oem_vendor")?.field_key ??
    dimensions[0]?.field_key ??
    null;

  const breakdownQuery = useQuery({
    queryKey: ["dashboard-dimension", activeDimension],
    queryFn: () => getDashboardDimension(activeDimension as string, undefined, 12),
    enabled: activeDimension !== null,
  });
  const breakdown = (breakdownQuery.data ?? null) as DimensionBreakdown | null;

  // ---- prioritization run: tracking only ----------------------------------------------
  // The run CONTROL lives on the LOB pages, because prioritization is scoped to a line of
  // business and that is where the owner of one works. The dashboard reports on it instead:
  // a live badge while a run is in flight, and per-LOB coverage in the table below.
  const runStatusQuery = useQuery({
    queryKey: ["reprioritize-status"],
    queryFn: getReprioritizeStatus,
    refetchInterval: (q) =>
      (q.state.data as ReprioritizeStatus | undefined)?.status === "running" ? 3000 : 30000,
  });
  const runStatus = (runStatusQuery.data ?? null) as ReprioritizeStatus | null;
  const isRunning = runStatus?.status === "running";

  // When a run finishes, refresh the metrics so the LOB "AI scored" column reflects it
  // rather than holding the pre-run numbers until the next 30s idle poll.
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !isRunning) {
      metricsQuery.refetch();
    }
    wasRunning.current = isRunning;
  }, [isRunning, metricsQuery]);

  const rangeLabel = RANGES.find((r) => r.days === days)?.label ?? `${days} days`;

  const severitySlices: DonutSlice[] = useMemo(() => {
    const byKey = new Map((m?.open_by_severity ?? []).map((b) => [b.key, b.count]));
    // Severity is ordinal, so the ring keeps critical -> info order rather than being
    // re-sorted by size: the reader is meant to see the rank, not the ranking.
    return SEVERITY_ORDER.filter((k) => (byKey.get(k) ?? 0) > 0).map((k) => ({
      key: k,
      count: byKey.get(k) ?? 0,
      color: tokens.severityColor(k),
    }));
  }, [m, tokens]);

  const progressSlices: DonutSlice[] = useMemo(() => {
    if (!m) return [];
    return [
      {
        key: "Open",
        count: m.total_open,
        color: tokens.severityColor("high"),
      },
      {
        key: "Remediated",
        count: m.total_remediated,
        color: tokens.statusColor("solution_status", "resolved"),
      },
    ];
  }, [m, tokens]);

  const remediationRate =
    m && m.total_groups > 0 ? Math.round((m.total_remediated / m.total_groups) * 100) : 0;

  // The explorer's bars use the selected measure, and the table under them is re-sorted the
  // same way - a chart and a table that disagree on order read as two different answers.
  const explorerRows = useMemo(
    () => [...(breakdown?.rows ?? [])].sort((a, b) => b[measure] - a[measure]),
    [breakdown, measure]
  );
  const barRows = useMemo(
    () =>
      explorerRows
        .map((r) => ({ key: r.key, count: r[measure] }))
        .filter((r) => r.count > 0),
    [explorerRows, measure]
  );

  const barColor =
    measure === "open_critical"
      ? tokens.severityColor("critical")
      : measure === "open_high"
        ? tokens.severityColor("high")
        : measure === "remediated"
          ? tokens.statusColor("solution_status", "resolved")
          : tokens.primarySeries;

  const deltas: Stat[] = [
    {
      icon: "alertc",
      sq: "sq-pink",
      value: num(act?.new_groups),
      label: "New vulnerabilities",
      breakdown: severityBreakdown(act?.new_groups_by_severity),
    },
    { icon: "bell", sq: "sq-pink", value: num(act?.new_notifications), label: "New alerts" },
    { icon: "building", sq: "sq-purple", value: num(act?.new_lobs), label: "New LOBs" },
    {
      icon: "check",
      sq: "sq-amber",
      value: num(act?.remediated),
      label: `Remediated in last ${rangeLabel}`,
    },
  ];

  const totals: Stat[] = [
    {
      icon: "alertc",
      sq: "sq-pink",
      value: num(act?.total_groups),
      label: "Total problems",
      breakdown: severityBreakdown(act?.total_by_severity),
    },
    {
      icon: "table",
      sq: "sq-purple",
      value: num(act?.total_raw_findings),
      label: "Total raw findings",
    },
    { icon: "server", sq: "sq-purple", value: num(act?.total_hosts), label: "Total hosts" },
    { icon: "building", sq: "sq-teal", value: num(act?.total_lobs), label: "Total LOBs" },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 26, paddingTop: 20 }}>
      <div className="qbar">
        <button className="qbadge">
          &lt;/&gt; J1QL <span style={{ color: "var(--fg-3)" }}>▾</span>
        </button>
        <input
          className="qinput"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && navigate("/results")}
          placeholder="Enter a query..."
          aria-label="J1QL query"
        />
        <span className="qact">
          <button className="iconbtn" aria-label="Query settings">
            <Icon name="gear" size={17} />
          </button>
        </span>
      </div>

      <section aria-labelledby="posture">
        <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 12 }}>
          <span className="cap" id="posture">
            Where the estate stands
          </span>
          {metricsQuery.isError && (
            <span className="muted" style={{ fontSize: 12 }}>
              Could not load metrics: {(metricsQuery.error as Error).message}
            </span>
          )}

          <span
            style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 8 }}
          >
            {isRunning && runStatus && (
              <span className="tagline t-info">
                Prioritizing {runStatus.lob ?? "whole estate"} · {runStatus.done}/
                {runStatus.total}
              </span>
            )}
            <button className="btn btn-ghost" onClick={() => navigate("/lobs")}>
              Run prioritization
            </button>
          </span>
        </div>

        <div className="kpis">
          <Kpi
            value={num(m?.total_open)}
            label="Total open vulnerabilities"
            sub={
              m
                ? `${num(m.open_critical)} critical · ${num(m.open_high)} high still open`
                : undefined
            }
            icon="alertc"
            badge="b-red"
          />
          <Kpi
            value={num(m?.total_remediated)}
            label="Total remediated"
            sub={m ? `${remediationRate}% of ${num(m.total_groups)} ever recorded` : undefined}
            icon="check"
            badge="b-emerald"
          />
          <Kpi
            value={num(m?.hosts_with_open)}
            label="Hosts with open findings"
            sub={m ? `of ${num(m.total_hosts)} hosts in inventory` : undefined}
            icon="server"
            badge="b-blue"
          />
          <Kpi
            value={m?.top_lob ? humanizeValue(m.top_lob.key) : "—"}
            label="LOB needing attention first"
            sub={
              m?.top_lob
                ? `${num(m.top_lob.open_critical)} critical · ${num(m.top_lob.open_high)} high · ${num(m.top_lob.open)} open`
                : undefined
            }
            icon="building"
            badge="b-pink"
            isText
          />
        </div>
      </section>

      <section
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(360px, 1fr))",
          gap: 14,
        }}
      >
        <div className="panel">
          <PanelHead
            title="Open work by severity"
            hint={m ? `${num(m.total_open)} open` : undefined}
          />
          <div style={{ padding: 18 }}>
            <DonutChart
              slices={severitySlices}
              total={m?.total_open}
              totalLabel="open"
              emptyMessage={
                metricsQuery.isLoading
                  ? "Loading…"
                  : "Nothing open — upload a scan to populate this."
              }
            />
          </div>
        </div>

        <div className="panel">
          <PanelHead
            title="Remediation progress"
            hint={m ? `${remediationRate}% closed` : undefined}
          />
          <div style={{ padding: 18 }}>
            <DonutChart
              slices={progressSlices}
              total={m?.total_groups}
              totalLabel="recorded"
              keepEmptySlices
              emptyMessage={
                metricsQuery.isLoading ? "Loading…" : "No vulnerabilities recorded yet."
              }
            />
          </div>
        </div>
      </section>

      <section className="panel" aria-labelledby="lobwise">
        <PanelHead
          id="lobwise"
          title="Line of business"
          hint="Ranked by open critical, then high"
        >
          <button className="btn btn-ghost" onClick={() => navigate("/lobs")}>
            Open LOBs
          </button>
        </PanelHead>
        <BreakdownRows
          rows={m?.lob_rows ?? []}
          emptyMessage={
            metricsQuery.isLoading ? "Loading…" : "No LOBs yet — create one to classify scans."
          }
          onSelect={() => navigate("/lobs")}
          runInfo={
            isRunning && runStatus
              ? { lob: runStatus.lob ?? null, done: runStatus.done, total: runStatus.total }
              : null
          }
        />
      </section>

      <section className="panel" aria-labelledby="slice">
        <PanelHead id="slice" title="Break down by">
          <select
            className="sel"
            value={activeDimension ?? ""}
            onChange={(e) => setDimension(e.target.value)}
            aria-label="Field to break down by"
          >
            {dimensions.map((d) => (
              <option key={d.field_key} value={d.field_key}>
                {d.label}
                {d.source === "column" ? "" : " (inventory)"}
              </option>
            ))}
          </select>
          <select
            className="sel"
            value={measure}
            onChange={(e) => setMeasure(e.target.value as MeasureKey)}
            aria-label="Measure to rank by"
          >
            {MEASURES.map((opt) => (
              <option key={opt.key} value={opt.key}>
                {opt.label}
              </option>
            ))}
          </select>
        </PanelHead>

        {dimensions.length === 0 ? (
          <div className="empty">
            {dimensionsQuery.isLoading
              ? "Loading…"
              : "No fields to slice by yet. Map an inventory to hosts to get OEM, MSP and your other template fields here."}
          </div>
        ) : (
          <>
            <div style={{ padding: "16px 18px 4px" }}>
              {barRows.length === 0 ? (
                <div className="empty">
                  {breakdownQuery.isLoading
                    ? "Loading…"
                    : `No ${MEASURES.find((x) => x.key === measure)?.label.toLowerCase()} to show for ${breakdown?.label ?? "this field"}.`}
                </div>
              ) : (
                <RankedBarChart
                  rows={barRows.map((r) => ({ ...r, color: barColor }))}
                  valueLabel={MEASURES.find((x) => x.key === measure)?.label ?? "Count"}
                  yAxisWidth={160}
                />
              )}
            </div>
            <BreakdownRows
              rows={explorerRows}
              emptyMessage={breakdownQuery.isLoading ? "Loading…" : "Nothing recorded for this field."}
            />
            <div className="tfoot">
              <span>
                {breakdown
                  ? `${breakdown.rows.length.toLocaleString()} ${breakdown.label.toLowerCase()} value${breakdown.rows.length === 1 ? "" : "s"}`
                  : "—"}
              </span>
              {breakdown && breakdown.truncated > 0 && (
                <span className="muted" style={{ marginLeft: "auto", fontSize: 12 }}>
                  +{breakdown.truncated.toLocaleString()} more not shown
                </span>
              )}
            </div>
          </>
        )}
      </section>

      <section aria-labelledby="wc">
        <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 12 }}>
          <span className="cap" id="wc">
            What's changed?
          </span>
          <select
            className="sel"
            style={{ marginLeft: "auto" }}
            value={days}
            onChange={(e) => setDays(Number(e.target.value))}
            aria-label="What's changed time range"
          >
            {RANGES.map((r) => (
              <option key={r.days} value={r.days}>
                Last {r.label}
              </option>
            ))}
          </select>
        </div>

        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))",
            gap: 14,
          }}
        >
          <div className="panel" style={{ padding: "18px 22px" }}>
            <StatRows rows={deltas} />
          </div>
          <div className="panel" style={{ padding: "18px 22px" }}>
            <StatRows rows={totals} />
          </div>
        </div>
      </section>
    </div>
  );
}
