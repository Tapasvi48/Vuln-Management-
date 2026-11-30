import { Fragment, useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { SaveBar } from "../uvm/kit";
import { getScoringConfig, updateScoringConfig, type ScoringConfig, type ScoringOptions } from "../../api/client";

/**
 * Risk scoring - score = threat rating (CrowdStrike ExPRT, else a public rating on the same
 * scale) + node criticality (1-10). One slider sets the balance; then bucket thresholds and
 * two rules.
 */

const RATING: { key: string; label: string; color: string; weight: string }[] = [
  { key: "CRITICAL", label: "Critical", color: "#f2826f", weight: "85–100" },
  { key: "HIGH", label: "High", color: "#e8b45f", weight: "62–84" },
  { key: "MEDIUM", label: "Medium", color: "#d8c66a", weight: "32–60" },
  { key: "LOW", label: "Low", color: "#74c995", weight: "5–30" },
];

type Metric = "threat" | "node_criticality" | "blast_radius";
const METRICS: { key: Metric; label: string; hint: string; color: string }[] = [
  { key: "threat", label: "Threat rating", hint: "ExPRT, placed within its level by CVSS · public if unrated", color: "#9aa4b2" },
  { key: "node_criticality", label: "Node criticality", hint: "1–10 per node type", color: "#6b7f99" },
  { key: "blast_radius", label: "Blast radius", hint: "Open hosts, log-scaled", color: "#4f5d70" },
];
const DEFAULTS: Record<Metric, number> = { threat: 40, node_criticality: 40, blast_radius: 20 };

/** Sets one weight and spreads the difference over the other two in proportion, so the
 *  three always sum to 100. */
function rebalance(w: Record<Metric, number>, key: Metric, value: number): Record<Metric, number> {
  const others = METRICS.map((m) => m.key).filter((k) => k !== key);
  const rest = 100 - value;
  const otherTotal = others.reduce((a, k) => a + w[k], 0);
  const next = { ...w, [key]: value } as Record<Metric, number>;
  if (otherTotal === 0) {
    next[others[0]] = Math.round(rest / 2);
    next[others[1]] = rest - next[others[0]];
  } else {
    next[others[0]] = Math.round((w[others[0]] / otherTotal) * rest);
    next[others[1]] = rest - next[others[0]];
  }
  return next;
}

const BUCKETS: { key: string; label: string }[] = [
  { key: "critical", label: "Critical" },
  { key: "high", label: "High" },
  { key: "medium", label: "Medium" },
];

function NumberField({ id, label, value, min, max, suffix, onChange }: {
  id: string; label: string; value: number; min: number; max: number; suffix?: string; onChange: (v: number) => void;
}) {
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <div className="row" style={{ gap: 6 }}>
        <input id={id} className="input input-sm num" type="number" min={min} max={max} value={value}
          onChange={(e) => onChange(Math.max(min, Math.min(max, Number(e.target.value))))} />
        {suffix && <span className="sub" style={{ whiteSpace: "nowrap" }}>{suffix}</span>}
      </div>
    </div>
  );
}

export function RiskScoringPanel() {
  const queryClient = useQueryClient();
  const configQuery = useQuery({ queryKey: ["scoring-config"], queryFn: getScoringConfig });
  const config = (configQuery.data ?? null) as ScoringConfig | null;

  // Share of the score per metric; always sums to 100.
  const [w, setW] = useState<Record<Metric, number>>(DEFAULTS);
  const [thresholds, setThresholds] = useState<Record<string, number>>({});
  const [options, setOptions] = useState<ScoringOptions | null>(null);
  const [saved, setSaved] = useState(false);

  const baseline = (c: ScoringConfig): Record<Metric, number> => {
    const raw = METRICS.map((m) => Math.max(0, c.weights[m.key] ?? DEFAULTS[m.key]));
    const total = raw.reduce((a, b) => a + b, 0) || 1;
    const out = Object.fromEntries(METRICS.map((m, i) => [m.key, Math.round((raw[i] / total) * 100)])) as Record<Metric, number>;
    out.blast_radius = 100 - out.threat - out.node_criticality;
    return out;
  };

  useEffect(() => {
    if (!config) return;
    setW(baseline(config));
    setThresholds(config.thresholds);
    setOptions(config.options);
  }, [config]);

  const dirty =
    !!config && !!options &&
    (JSON.stringify(w) !== JSON.stringify(baseline(config)) ||
      JSON.stringify(thresholds) !== JSON.stringify(config.thresholds) ||
      JSON.stringify(options) !== JSON.stringify(config.options));

  const save = useMutation({
    mutationFn: () =>
      updateScoringConfig({
        weights: w,
        thresholds,
        options: options ?? undefined,
      }),
    onSuccess: () => {
      setSaved(true);
      queryClient.invalidateQueries({ queryKey: ["scoring-config"] });
    },
  });

  if (!config || !options) {
    return <div className="panel panel-p sub">{configQuery.isError ? "Could not load." : "Loading…"}</div>;
  }
  const edit = <K extends keyof ScoringOptions>(key: K, value: ScoringOptions[K]) => {
    setOptions({ ...options, [key]: value });
    setSaved(false);
  };
  const rules = Object.fromEntries((config.public_rating_rules ?? []).map((r) => [r.rating, r.rule]));

  return (
    <>
      <div className="panel panel-p stack" style={{ gap: 14 }}>
        <div className="row">
          <span className="h2 grow">Weights</span>
          {JSON.stringify(w) !== JSON.stringify(DEFAULTS) && (
            <button className="btn btn-ghost btn-sm" onClick={() => { setW(DEFAULTS); setSaved(false); }}>Reset 40 / 40 / 20</button>
          )}
        </div>
        <div className="meter" style={{ height: 8 }}>
          {METRICS.map((m) => <i key={m.key} style={{ width: `${w[m.key]}%`, background: m.color }} />)}
        </div>
        <div className="grid3" style={{ display: "grid", gridTemplateColumns: "repeat(3, minmax(0, 1fr))", gap: 14 }}>
          {METRICS.map((m) => (
            <div key={m.key} className="stack" style={{ gap: 4 }}>
              <div className="row">
                <span className="dot" style={{ background: m.color }} />
                <span className="lbl grow" style={{ fontSize: 13, fontWeight: 550, color: "var(--fg-2)" }}>{m.label}</span>
                <span className="num" style={{ fontSize: 20, fontWeight: 600 }}>{w[m.key]}%</span>
              </div>
              <input type="range" min={0} max={100} step={5} value={w[m.key]} aria-label={`${m.label} weight`}
                onChange={(e) => { setW(rebalance(w, m.key, Number(e.target.value))); setSaved(false); }}
                style={{ width: "100%", accentColor: "#8d97a6" }} />
              <span className="sub" style={{ fontSize: 12 }}>{m.hint}</span>
            </div>
          ))}
        </div>
        <div className="row" style={{ gap: 10 }}>
          <NumberField id="opt-host-cap" label="Blast radius is full at" min={2} max={100000} suffix="open hosts"
            value={options.host_count_cap} onChange={(v) => edit("host_count_cap", v)} />
        </div>
      </div>

      <div className="panel panel-p stack" style={{ gap: 10 }}>
        <span className="h2">Threat rating</span>
        <div className="rtable">
          <div className="hd">Rating</div><div className="hd" title="Within its level, the CVE's CVSS sets the value: 9.8 scores above 9.7">Value (by CVSS)</div><div className="hd">Public rating when CrowdStrike has none</div>
          {RATING.map((r) => (
            <Fragment key={r.key}>
              <div><span className="dot" style={{ background: r.color }} />{r.label}</div>
              <div className="num">{r.weight}</div>
              <div style={{ color: "var(--fg-3)" }}>{rules[r.key] ?? "—"}</div>
            </Fragment>
          ))}
        </div>
      </div>

      <div className="panel panel-p stack" style={{ gap: 12 }}>
        <span className="h2">Priority from score</span>
        <div className="meter" style={{ height: 6 }}>
          <i style={{ width: `${thresholds.medium}%`, background: "#3f5a4b" }} />
          <i style={{ width: `${thresholds.high - thresholds.medium}%`, background: "#6b6440" }} />
          <i style={{ width: `${thresholds.critical - thresholds.high}%`, background: "#7a5f37" }} />
          <i style={{ width: `${100 - thresholds.critical}%`, background: "#7d4237" }} />
        </div>
        <div className="grid4">
          {BUCKETS.map((b) => (
            <NumberField key={b.key} id={`thr-${b.key}`} label={`${b.label} ≥`} min={0} max={100} value={thresholds[b.key] ?? 0}
              onChange={(v) => { setThresholds({ ...thresholds, [b.key]: v }); setSaved(false); }} />
          ))}
          <NumberField id="thr-prio" label="Prioritised ≥" min={0} max={100} value={options.prioritize_threshold}
            onChange={(v) => edit("prioritize_threshold", v)} />
        </div>
      </div>

      <div className="panel panel-p stack" style={{ gap: 12 }}>
        <span className="h2">Rules</span>
        <div className="grid2">
          <NumberField id="opt-node-floor" label="Exploited + node criticality ≥ … → Critical"
            min={0} max={10} suffix="0 = off" value={options.critical_node_floor} onChange={(v) => edit("critical_node_floor", v)} />
          <NumberField id="opt-ctrl-max" label="Max reduction from a compensating control" min={0} max={90} suffix="%"
            value={Math.round(options.max_control_reduction * 100)} onChange={(v) => edit("max_control_reduction", v / 100)} />
        </div>
        <span className="sub">Exploited in the wild is never below High.</span>
      </div>

      <SaveBar dirty={dirty} saving={save.isPending} saved={saved} error={save.isError ? "Save failed" : null} onSave={() => save.mutate()} />
    </>
  );
}
