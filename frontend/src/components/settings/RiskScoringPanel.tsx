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
  { key: "CRITICAL", label: "Critical", color: "#f2826f", weight: "100" },
  { key: "HIGH", label: "High", color: "#e8b45f", weight: "75" },
  { key: "MEDIUM", label: "Medium", color: "#d8c66a", weight: "40" },
  { key: "LOW", label: "Low", color: "#74c995", weight: "10" },
];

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

  // % of the score from the threat rating (the rest is node criticality).
  const [threatPct, setThreatPct] = useState(50);
  const [thresholds, setThresholds] = useState<Record<string, number>>({});
  const [options, setOptions] = useState<ScoringOptions | null>(null);
  const [saved, setSaved] = useState(false);

  const baselinePct = (c: ScoringConfig) => {
    const t = c.weights.threat ?? 50;
    const n = c.weights.node_criticality ?? 50;
    return t + n > 0 ? Math.round((t / (t + n)) * 100) : 50;
  };

  useEffect(() => {
    if (!config) return;
    setThreatPct(baselinePct(config));
    setThresholds(config.thresholds);
    setOptions(config.options);
  }, [config]);

  const dirty =
    !!config && !!options &&
    (threatPct !== baselinePct(config) ||
      JSON.stringify(thresholds) !== JSON.stringify(config.thresholds) ||
      JSON.stringify(options) !== JSON.stringify(config.options));

  const save = useMutation({
    mutationFn: () =>
      updateScoringConfig({
        weights: { threat: threatPct, node_criticality: 100 - threatPct },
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
          <span className="h2 grow">Balance</span>
          {threatPct !== 50 && (
            <button className="btn btn-ghost btn-sm" onClick={() => { setThreatPct(50); setSaved(false); }}>Reset 50/50</button>
          )}
        </div>
        <div className="mix">
          <div className="side">
            <span className="pct">{threatPct}%</span>
            <span className="lbl">Threat rating</span>
            <span className="hint">ExPRT · public if unrated</span>
          </div>
          <input type="range" min={0} max={100} step={5} value={threatPct} aria-label="Balance between threat rating and node criticality"
            onChange={(e) => { setThreatPct(Number(e.target.value)); setSaved(false); }} />
          <div className="side r">
            <span className="pct">{100 - threatPct}%</span>
            <span className="lbl">Node criticality</span>
            <span className="hint">1–10 per node type</span>
          </div>
        </div>
      </div>

      <div className="panel panel-p stack" style={{ gap: 10 }}>
        <span className="h2">Threat rating</span>
        <div className="rtable">
          <div className="hd">Rating</div><div className="hd">Weight</div><div className="hd">Public rating when CrowdStrike has none</div>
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
