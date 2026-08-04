import { useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Icon } from "../uvm/Icon";
import {
  getScoringConfig,
  previewScore,
  reprioritizeAll,
  updateScoringConfig,
  type ScoreContribution,
  type ScoringConfig,
  type ScoringOptions,
  type SignalMeta,
} from "../../api/client";

/**
 * Risk scoring — how important each signal is, out of 10.
 *
 * This replaced a mock (eight invented sliders over local useState, Save wired to nothing),
 * and then replaced its own first attempt, which had two problems the second version fixes:
 *
 *  1. Sliders ran 0-50 and the score was the raw sum, so the numbers were absolute points
 *     and every edit silently changed what "out of 100" meant. They now run 0-10 as plain
 *     importances; the backend rescales whatever they sum to, so the score is always out of
 *     100 and only the RATIOS between signals matter.
 *
 *  2. There were two weight tables and a "redistribute when there is no exploit evidence"
 *     switch. That knob existed only to undo arithmetic that already works - multiplying a
 *     signal that measured zero by its weight gives zero. One table now, no switch.
 *
 * The consequence of (2) is a real ceiling and the panel says so out loud: with exploit
 * evidence at ~30% of the score, a finding nobody has proven exploitable cannot exceed 70
 * however bad it is otherwise. That is a threshold-setting problem, not a bug, so the
 * achievable maximum is drawn on the same scale as the thresholds.
 */

const SIGNAL_COLOR: Record<string, string> = {
  exploit_evidence: "#e0402a",
  node_criticality: "#60a5fa",
  epss: "#34d399",
  cvss: "#f59e0b",
  ai_judgment: "#a78bfa",
  host_count: "#5eead4",
};

const BUCKET_TONE: Record<string, string> = {
  critical: "#e0402a",
  high: "#f59e0b",
  medium: "#eab308",
  low: "#22c55e",
};

const MAX_IMPORTANCE = 10;

/** A middling finding: a maxed-out one would sit pinned at the top and stop responding. */
const SAMPLE = {
  cvss_v3: 8.1,
  epss_percentile: 0.82,
  node_criticality: 7,
  host_count: 24,
  ai_risk_score: 62,
};

/**
 * Stored weights are absolute (30/20/15/...). The sliders are 0-10 importances, so the set
 * is scaled to fit on load. Safe because scoring rescales anyway - only ratios survive, and
 * they are preserved here.
 */
function toImportanceScale(weights: Record<string, number>): Record<string, number> {
  const max = Math.max(0, ...Object.values(weights));
  if (max <= MAX_IMPORTANCE) return { ...weights };
  const factor = MAX_IMPORTANCE / max;
  return Object.fromEntries(
    Object.entries(weights).map(([key, value]) => [key, Math.round(value * factor)])
  );
}

function SignalRow({
  signal,
  importance,
  share,
  enabled,
  contribution,
  onChange,
  onToggle,
}: {
  signal: SignalMeta;
  importance: number;
  share: number;
  enabled: boolean;
  contribution: ScoreContribution | undefined;
  onChange: (value: number) => void;
  onToggle: (on: boolean) => void;
}) {
  const tone = SIGNAL_COLOR[signal.key] ?? "#94a3b8";
  return (
    <div
      style={{ padding: "13px 0", borderBottom: "1px solid #1c1e22", opacity: enabled ? 1 : 0.45 }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
        <button
          role="switch"
          aria-checked={enabled}
          aria-label={`${signal.label} enabled`}
          className="toggle"
          onClick={() => onToggle(!enabled)}
          style={{ border: 0, cursor: "pointer" }}
        >
          <i />
        </button>
        <b style={{ fontWeight: 500, fontSize: 13.5 }}>{signal.label}</b>
        <span
          style={{ marginLeft: "auto", display: "flex", alignItems: "baseline", gap: 10 }}
        >
          {/* The importance is what you set. The share is arithmetic — it moves when any
              other slider moves, so it is deliberately the quieter of the two. */}
          <span className="mono" style={{ fontSize: 18, fontWeight: 600, color: tone }}>
            {enabled ? importance : "—"}
            <span className="muted" style={{ fontSize: 12, fontWeight: 400 }}>
              /10
            </span>
          </span>
          <span className="muted" style={{ fontSize: 11.5, minWidth: 74, textAlign: "right" }}>
            {enabled ? `= ${Math.round(share)}% of score` : "not counted"}
          </span>
        </span>
      </div>

      <div className="slider">
        <input
          type="range"
          min={0}
          max={MAX_IMPORTANCE}
          step={1}
          value={importance}
          disabled={!enabled}
          onChange={(e) => onChange(Number(e.target.value))}
          aria-label={`${signal.label} importance out of 10`}
          style={{ accentColor: tone }}
        />
        <span className="val">{importance}</span>
      </div>

      <p className="hint" style={{ marginTop: 8 }}>
        {signal.help}
      </p>

      {enabled && contribution && (
        <p className="hint" style={{ marginTop: 6, color: tone }}>
          On the sample: {contribution.points.toFixed(1)} of {contribution.weight.toFixed(0)}{" "}
          points ({contribution.detail}).
        </p>
      )}
    </div>
  );
}

/** The 0-100 scale, its bucket cut-points, the sample's score, and the highest score a
 *  finding with no exploit evidence can reach — the four things that have to agree. */
function ThresholdScale({
  thresholds,
  score,
  unprovenMax,
}: {
  thresholds: Record<string, number>;
  score: number | null;
  unprovenMax: number | null;
}) {
  const critical = thresholds.critical ?? 85;
  const high = thresholds.high ?? 70;
  const medium = thresholds.medium ?? 40;
  const bands = [
    { key: "low", from: 0, to: medium },
    { key: "medium", from: medium, to: high },
    { key: "high", from: high, to: critical },
    { key: "critical", from: critical, to: 100 },
  ];

  return (
    <div style={{ position: "relative", paddingTop: 8, paddingBottom: 34 }}>
      <div style={{ display: "flex", height: 10, borderRadius: 5, overflow: "hidden" }}>
        {bands.map((b) => (
          <div
            key={b.key}
            title={`${b.key}: ${b.from}–${b.to}`}
            style={{
              width: `${Math.max(0, b.to - b.from)}%`,
              background: BUCKET_TONE[b.key],
              opacity: 0.85,
            }}
          />
        ))}
      </div>

      {unprovenMax !== null && unprovenMax < 100 && (
        <div
          title={`No finding without exploit evidence can score above ${Math.round(unprovenMax)}`}
          style={{
            position: "absolute",
            top: 4,
            left: `${unprovenMax}%`,
            width: `${100 - unprovenMax}%`,
            height: 18,
            background:
              "repeating-linear-gradient(45deg, rgba(10,11,13,.75) 0 4px, transparent 4px 8px)",
            borderLeft: "1px dashed var(--fg-3)",
            pointerEvents: "none",
          }}
        />
      )}

      {score !== null && (
        <div
          style={{
            position: "absolute",
            top: 2,
            left: `${Math.min(100, Math.max(0, score))}%`,
            transform: "translateX(-50%)",
            textAlign: "center",
          }}
        >
          <div style={{ width: 2, height: 22, background: "var(--fg)", margin: "0 auto" }} />
          <span className="mono" style={{ fontSize: 11, whiteSpace: "nowrap" }}>
            {score.toFixed(0)}
          </span>
        </div>
      )}
    </div>
  );
}

export function RiskScoringPanel() {
  const queryClient = useQueryClient();
  const [weights, setWeights] = useState<Record<string, number>>({});
  const [thresholds, setThresholds] = useState<Record<string, number>>({});
  const [options, setOptions] = useState<ScoringOptions | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  const configQuery = useQuery({ queryKey: ["scoring-config"], queryFn: getScoringConfig });
  const config = (configQuery.data ?? null) as ScoringConfig | null;

  // The saved config expressed on the slider scale — also the baseline "dirty" compares
  // against, so simply opening the page never looks like an unsaved edit.
  const baseline = useMemo(
    () => (config ? toImportanceScale(config.weights) : {}),
    [config]
  );

  useEffect(() => {
    if (!config) return;
    setWeights(toImportanceScale(config.weights));
    setThresholds(config.thresholds);
    setOptions(config.options);
  }, [config, baseline]);

  const enabled = useMemo(() => options?.enabled_signals ?? [], [options]);
  const total = useMemo(
    () => enabled.reduce((sum, key) => sum + (weights[key] ?? 0), 0),
    [enabled, weights]
  );
  const shareOf = (key: string) => (total > 0 ? ((weights[key] ?? 0) / total) * 100 : 0);

  /** Highest score reachable with no exploit evidence: everything except that signal's share. */
  const unprovenMax = useMemo(() => {
    if (!enabled.includes("exploit_evidence") || total <= 0) return 100;
    return 100 - shareOf("exploit_evidence");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, total, weights]);

  const previewQuery = useQuery({
    queryKey: ["scoring-preview", JSON.stringify(weights), JSON.stringify(enabled)],
    queryFn: () =>
      previewScore({
        ...SAMPLE,
        evidence: ["cisa_kev"],
        weights,
        enabled_signals: enabled,
      }),
    enabled: Object.keys(weights).length > 0,
  });
  const preview = previewQuery.data ?? null;
  const contributions = new Map((preview?.contributions ?? []).map((c) => [c.key, c]));

  const dirty = useMemo(() => {
    if (!config || !options) return false;
    return (
      JSON.stringify(weights) !== JSON.stringify(baseline) ||
      JSON.stringify(thresholds) !== JSON.stringify(config.thresholds) ||
      JSON.stringify(options) !== JSON.stringify(config.options)
    );
  }, [config, baseline, weights, thresholds, options]);

  const saveMutation = useMutation({
    mutationFn: async (alsoRescore: boolean) => {
      await updateScoringConfig({ weights, thresholds, options: options ?? undefined });
      if (alsoRescore) await reprioritizeAll();
    },
    onSuccess: (_d, alsoRescore) => {
      setSaveError(null);
      setSaved(true);
      queryClient.invalidateQueries({ queryKey: ["scoring-config"] });
      if (alsoRescore) queryClient.invalidateQueries({ queryKey: ["system-notifications"] });
    },
    onError: (e: unknown) => {
      setSaved(false);
      setSaveError(
        (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail ??
          (e as Error).message
      );
    },
  });

  const toggleSignal = (key: string, on: boolean) =>
    setOptions((prev) => {
      if (!prev) return prev;
      const next = new Set(prev.enabled_signals);
      if (on) next.add(key);
      else next.delete(key);
      return {
        ...prev,
        enabled_signals: (config?.signals ?? []).map((s) => s.key).filter((k) => next.has(k)),
      };
    });

  const resetToDefaults = () => {
    if (!config) return;
    setWeights(toImportanceScale(config.default_weights));
    setThresholds(config.default_thresholds);
    setOptions((prev) =>
      prev ? { ...prev, enabled_signals: config.signals.map((s) => s.key) } : prev
    );
  };

  if (configQuery.isLoading || !config || !options) {
    return <div className="panel panel-p empty">Loading scoring configuration…</div>;
  }
  if (configQuery.isError) {
    return (
      <div className="panel panel-p empty">
        Could not load scoring configuration: {(configQuery.error as Error).message}
      </div>
    );
  }

  const noneEnabled = enabled.length === 0 || total <= 0;

  return (
    <>
      <div className="panel panel-p">
        <div style={{ display: "flex", alignItems: "baseline", gap: 10 }}>
          <span className="cap">Signals</span>
          <span className="muted" style={{ fontSize: 12, marginLeft: "auto" }}>
            {enabled.length} of {config.signals.length} on
          </span>
        </div>
        <p className="hint" style={{ marginTop: 6 }}>
          Rate each signal 0–10 for how much it should matter. Only the ratios count — the
          score is always out of 100, so a signal's share is its rating divided by the total.
        </p>

        <div
          style={{
            display: "flex",
            height: 10,
            borderRadius: 5,
            overflow: "hidden",
            margin: "12px 0 2px",
          }}
        >
          {config.signals.map((s) => {
            const w = enabled.includes(s.key) ? (weights[s.key] ?? 0) : 0;
            if (w <= 0 || total <= 0) return null;
            return (
              <div
                key={s.key}
                title={`${s.label}: ${Math.round((w / total) * 100)}%`}
                style={{
                  width: `${(w / total) * 100}%`,
                  background: SIGNAL_COLOR[s.key],
                  borderRight: "2px solid var(--panel)",
                }}
              />
            );
          })}
        </div>

        {noneEnabled && (
          <p className="hint" style={{ color: "#f87171", marginTop: 8 }}>
            Every signal is off (or rated 0) — nothing would score above 0.
          </p>
        )}

        {config.signals.map((signal) => (
          <SignalRow
            key={signal.key}
            signal={signal}
            importance={weights[signal.key] ?? 0}
            share={shareOf(signal.key)}
            enabled={enabled.includes(signal.key)}
            contribution={contributions.get(signal.key)}
            onChange={(value) => setWeights({ ...weights, [signal.key]: value })}
            onToggle={(on) => toggleSignal(signal.key, on)}
          />
        ))}
      </div>

      <div className="panel panel-p">
        <div style={{ display: "flex", alignItems: "baseline", gap: 10 }}>
          <span className="cap">Bucket thresholds</span>
          <span className="muted" style={{ fontSize: 12, marginLeft: "auto" }}>
            Score at or above each cut-point lands in that bucket
          </span>
        </div>

        <ThresholdScale
          thresholds={thresholds}
          score={preview?.score ?? null}
          unprovenMax={unprovenMax}
        />

        {unprovenMax < (thresholds.critical ?? 85) && (
          <p className="hint" style={{ color: "#facc15", marginBottom: 12 }}>
            Exploit evidence is {Math.round(shareOf("exploit_evidence"))}% of the score, so a
            finding nobody has proven exploitable tops out at{" "}
            <b>{Math.round(unprovenMax)}</b> — below your critical cut-point of{" "}
            {thresholds.critical}. Nothing unproven can ever be critical. That is a real policy
            choice; if it is not the one you want, lower the critical threshold or the exploit
            rating. The hatched band on the scale is the unreachable range.
          </p>
        )}

        <div className="rowfields">
          {(["critical", "high", "medium"] as const).map((bucket) => (
            <div className="field" key={bucket}>
              <label htmlFor={`thr-${bucket}`}>
                {bucket.charAt(0).toUpperCase() + bucket.slice(1)} at or above
              </label>
              <input
                id={`thr-${bucket}`}
                className="input mono"
                type="number"
                min={0}
                max={100}
                value={thresholds[bucket] ?? 0}
                onChange={(e) =>
                  setThresholds({ ...thresholds, [bucket]: Number(e.target.value) })
                }
              />
            </div>
          ))}
          <div className="field">
            <label htmlFor="thr-prioritize">Prioritise at risk ≥</label>
            <input
              id="thr-prioritize"
              className="input mono"
              type="number"
              min={0}
              max={100}
              value={options.prioritize_threshold}
              onChange={(e) =>
                setOptions({ ...options, prioritize_threshold: Number(e.target.value) })
              }
            />
          </div>
        </div>

        <div
          style={{
            marginTop: 16,
            paddingTop: 14,
            borderTop: "1px solid #1c1e22",
            display: "flex",
            alignItems: "center",
            gap: 14,
            flexWrap: "wrap",
          }}
        >
          <div>
            <span className="cap" style={{ display: "block", marginBottom: 6 }}>
              Live sample
            </span>
            <p className="hint" style={{ maxWidth: "58ch" }}>
              CVSS {SAMPLE.cvss_v3}, EPSS percentile {SAMPLE.epss_percentile}, node criticality{" "}
              {SAMPLE.node_criticality}/10, {SAMPLE.host_count} hosts, AI{" "}
              {SAMPLE.ai_risk_score}/100, listed in CISA KEV — scored through the same engine
              the pipeline uses, with your unsaved changes.
            </p>
          </div>
          <div style={{ marginLeft: "auto", textAlign: "right" }}>
            <div
              className="mono"
              style={{
                fontSize: 34,
                fontWeight: 600,
                lineHeight: 1.1,
                color: preview ? (BUCKET_TONE[preview.bucket] ?? "var(--fg)") : "var(--fg-3)",
              }}
            >
              {preview ? preview.score.toFixed(0) : "—"}
            </div>
            {preview && (
              <span
                className={`pill s-${
                  preview.bucket === "critical"
                    ? "crit"
                    : preview.bucket === "medium"
                      ? "med"
                      : preview.bucket
                }`}
              >
                {preview.bucket}
              </span>
            )}
          </div>
        </div>
      </div>

      <div className="savebar">
        <p className="hint">
          {dirty
            ? "Unsaved changes. Saving stores the ratings; existing vulnerabilities keep their scores until a prioritization run re-scores them."
            : saved
              ? "Saved."
              : "No changes."}
        </p>
        <button className="btn btn-ghost" onClick={resetToDefaults} disabled={saveMutation.isPending}>
          Reset to defaults
        </button>
        <button
          className="btn"
          onClick={() => saveMutation.mutate(false)}
          disabled={!dirty || noneEnabled || saveMutation.isPending}
        >
          Save
        </button>
        <button
          className="btn btn-primary"
          onClick={() => saveMutation.mutate(true)}
          disabled={noneEnabled || saveMutation.isPending}
          title="Saves, then starts a full prioritization run — watch it from the bell."
        >
          <Icon name="spark" size={15} strokeWidth={1.8} />
          {saveMutation.isPending ? "Working…" : "Save and rescore"}
        </button>
      </div>

      {saveError && (
        <p className="hint" style={{ color: "#f87171" }}>
          {saveError}
        </p>
      )}
    </>
  );
}
