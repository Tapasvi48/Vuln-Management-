import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { SaveBar, Toggle } from "../uvm/kit";
import {
  getScoringConfig,
  updateScoringConfig,
  type ScoringConfig,
  type ScoringOptions,
} from "../../api/client";

/**
 * Risk scoring — four signals, their relative importance, and where the buckets start.
 *
 * Importances are 0-10 and only their ratios matter: the backend rescales the enabled set
 * to 100, so a score is always out of 100. The bar under the sliders is that rescaled
 * split, which is the thing an admin is actually choosing.
 *
 * Evidence strengths sit behind a fold because they are rarely changed and are a long list.
 */

const SIGNAL_COLOR: Record<string, string> = {
  exploit_evidence: "#ff6b57",
  cve_risk: "#f9a8d4",
  node_criticality: "#60a5fa",
  host_count: "#5eead4",
};

const BUCKETS: { key: string; label: string; tone: string }[] = [
  { key: "critical", label: "Critical", tone: "#ff6b57" },
  { key: "high", label: "High", tone: "#fbbf24" },
  { key: "medium", label: "Medium", tone: "#fde047" },
];

const MAX = 10;

/** Stored weights are points (30/30/30/10); sliders are 0-10. Ratios are preserved. */
function toImportance(weights: Record<string, number>): Record<string, number> {
  const max = Math.max(0, ...Object.values(weights));
  if (max <= MAX) return { ...weights };
  return Object.fromEntries(
    Object.entries(weights).map(([k, v]) => [k, Math.round((v * MAX) / max)])
  );
}

function NumberField({
  id,
  label,
  value,
  min,
  max,
  suffix,
  onChange,
}: {
  id: string;
  label: string;
  value: number;
  min: number;
  max: number;
  suffix?: string;
  onChange: (value: number) => void;
}) {
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <div className="row" style={{ gap: 6 }}>
        <input
          id={id}
          className="input num"
          type="number"
          min={min}
          max={max}
          value={value}
          onChange={(e) => onChange(Math.max(min, Math.min(max, Number(e.target.value))))}
        />
        {suffix && <span className="sub">{suffix}</span>}
      </div>
    </div>
  );
}

export function RiskScoringPanel() {
  const queryClient = useQueryClient();
  const configQuery = useQuery({ queryKey: ["scoring-config"], queryFn: getScoringConfig });
  const config = (configQuery.data ?? null) as ScoringConfig | null;

  const [weights, setWeights] = useState<Record<string, number>>({});
  const [thresholds, setThresholds] = useState<Record<string, number>>({});
  const [tiers, setTiers] = useState<Record<string, number>>({});
  const [options, setOptions] = useState<ScoringOptions | null>(null);
  const [saved, setSaved] = useState(false);

  const baseline = useMemo(() => (config ? toImportance(config.weights) : {}), [config]);

  useEffect(() => {
    if (!config) return;
    setWeights(toImportance(config.weights));
    setThresholds(config.thresholds);
    setTiers(config.evidence_tiers);
    setOptions(config.options);
  }, [config]);

  const enabled = options?.enabled_signals ?? [];
  const total = enabled.reduce((sum, key) => sum + (weights[key] ?? 0), 0);
  const share = (key: string) =>
    enabled.includes(key) && total > 0 ? ((weights[key] ?? 0) / total) * 100 : 0;

  const dirty =
    !!config &&
    !!options &&
    (JSON.stringify(weights) !== JSON.stringify(baseline) ||
      JSON.stringify(thresholds) !== JSON.stringify(config.thresholds) ||
      JSON.stringify(tiers) !== JSON.stringify(config.evidence_tiers) ||
      JSON.stringify(options) !== JSON.stringify(config.options));

  const save = useMutation({
    mutationFn: () =>
      updateScoringConfig({
        weights,
        thresholds,
        evidence_tiers: tiers,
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
  const unprovenMax = 100 - share("exploit_evidence");

  return (
    <>
      <div className="panel panel-p stack">
        <div className="row">
          <span className="h2 grow">Signals</span>
          <button
            className="btn btn-ghost btn-sm"
            onClick={() => {
              setWeights(toImportance(config.default_weights));
              setSaved(false);
            }}
          >
            Reset
          </button>
        </div>

        <div className="meter" style={{ height: 10 }}>
          {config.signals.map((s) => (
            <i
              key={s.key}
              title={`${s.label} ${Math.round(share(s.key))}%`}
              style={{ width: `${share(s.key)}%`, background: SIGNAL_COLOR[s.key] ?? "#94a3b8" }}
            />
          ))}
        </div>

        <div>
          {config.signals.map((signal) => {
            const on = enabled.includes(signal.key);
            const tone = SIGNAL_COLOR[signal.key] ?? "#94a3b8";
            return (
              <div key={signal.key} className="togline" style={{ alignItems: "center", opacity: on ? 1 : 0.5 }}>
                <Toggle
                  checked={on}
                  label={`${signal.label} enabled`}
                  onChange={(next) => {
                    const set = new Set(enabled);
                    if (next) set.add(signal.key);
                    else set.delete(signal.key);
                    edit(
                      "enabled_signals",
                      config.signals.map((s) => s.key).filter((k) => set.has(k))
                    );
                  }}
                />
                <div className="tx">
                  <b>{signal.label}</b>
                  <p>{signal.help}</p>
                </div>
                <input
                  type="range"
                  min={0}
                  max={MAX}
                  step={1}
                  disabled={!on}
                  value={weights[signal.key] ?? 0}
                  aria-label={`${signal.label} importance`}
                  onChange={(e) => {
                    setWeights({ ...weights, [signal.key]: Number(e.target.value) });
                    setSaved(false);
                  }}
                  style={{ width: 200, accentColor: tone }}
                />
                <span className="num" style={{ width: 46, textAlign: "right", fontWeight: 600, color: tone }}>
                  {Math.round(share(signal.key))}%
                </span>
              </div>
            );
          })}
        </div>
      </div>

      <div className="panel panel-p stack">
        <span className="h2">Priority thresholds</span>
        <div style={{ position: "relative", height: 26 }}>
          <div className="meter" style={{ height: 10, marginTop: 8 }}>
            <i style={{ width: `${thresholds.medium}%`, background: "#4ade80" }} />
            <i style={{ width: `${thresholds.high - thresholds.medium}%`, background: "#fde047" }} />
            <i style={{ width: `${thresholds.critical - thresholds.high}%`, background: "#fbbf24" }} />
            <i style={{ width: `${100 - thresholds.critical}%`, background: "#ff6b57" }} />
          </div>
          <span
            title="Highest score reachable with no exploit evidence"
            style={{
              position: "absolute",
              left: `${unprovenMax}%`,
              top: 0,
              height: 26,
              borderLeft: "2px dashed #f4f5f7",
            }}
          />
        </div>
        <span className="sub">
          Dashed line: the most a finding with no exploit evidence can score ({Math.round(unprovenMax)}).
        </span>
        <div className="grid4">
          {BUCKETS.map((b) => (
            <NumberField
              key={b.key}
              id={`thr-${b.key}`}
              label={`${b.label} at ≥`}
              min={0}
              max={100}
              value={thresholds[b.key] ?? 0}
              onChange={(v) => {
                setThresholds({ ...thresholds, [b.key]: v });
                setSaved(false);
              }}
            />
          ))}
          <NumberField
            id="thr-prio"
            label="Prioritised at ≥"
            min={0}
            max={100}
            value={options.prioritize_threshold}
            onChange={(v) => edit("prioritize_threshold", v)}
          />
        </div>
      </div>

      <div className="panel panel-p stack">
        <span className="h2">Rules</span>
        <div className="grid3">
          <NumberField
            id="opt-node-floor"
            label="Exploited in the wild + node criticality ≥ … is Critical"
            min={0}
            max={10}
            suffix="0 = off"
            value={options.critical_node_floor}
            onChange={(v) => edit("critical_node_floor", v)}
          />
          <NumberField
            id="opt-epss-share"
            label="No ExPRT rating: EPSS share of CVE risk"
            min={0}
            max={100}
            suffix="% (rest CVSS)"
            value={Math.round(options.fallback_epss_share * 100)}
            onChange={(v) => edit("fallback_epss_share", v / 100)}
          />
          <NumberField
            id="opt-ctrl-max"
            label="Most a compensating control can take off"
            min={0}
            max={90}
            suffix="%"
            value={Math.round(options.max_control_reduction * 100)}
            onChange={(v) => edit("max_control_reduction", v / 100)}
          />
        </div>
      </div>

      <details className="fold">
        <summary>
          Evidence strength
          <span className="sub right" style={{ fontWeight: 400 }}>
            How much each kind of evidence counts. Strongest one wins.
          </span>
        </summary>
        <div className="body">
          <div className="grid2">
            {config.evidence_tier_meta.map((tier) => (
              <div key={tier.key} className="row">
                <span className="grow" style={{ fontSize: 13 }}>
                  {tier.label}
                </span>
                <input
                  type="range"
                  min={0}
                  max={100}
                  step={5}
                  value={Math.round((tiers[tier.key] ?? 0) * 100)}
                  aria-label={`${tier.label} strength`}
                  onChange={(e) => {
                    setTiers({ ...tiers, [tier.key]: Number(e.target.value) / 100 });
                    setSaved(false);
                  }}
                  style={{ width: 130 }}
                />
                <span className="num" style={{ width: 40, textAlign: "right" }}>
                  {Math.round((tiers[tier.key] ?? 0) * 100)}%
                </span>
              </div>
            ))}
          </div>
          <div>
            <button
              className="btn btn-ghost btn-sm"
              onClick={() => {
                setTiers(config.default_evidence_tiers);
                setSaved(false);
              }}
            >
              Reset strengths
            </button>
          </div>
        </div>
      </details>

      <SaveBar
        dirty={dirty}
        saving={save.isPending}
        saved={saved}
        error={save.isError ? "Save failed" : null}
        onSave={() => save.mutate()}
      />
    </>
  );
}
