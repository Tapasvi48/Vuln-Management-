import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Toggle } from "../uvm/kit";
import {
  getRemediationPolicy,
  runFollowups,
  updateRemediationPolicy,
  type RemediationPolicy,
} from "../../api/client";

/**
 * Remediation deadlines — how many days each priority gets, and what happens automatically.
 * Changing these needs no rescore: deadlines are worked out from first-seen date and
 * priority every time they are shown.
 */

const BUCKETS: { key: string; label: string; tone: string }[] = [
  { key: "critical", label: "Critical", tone: "#ff6b57" },
  { key: "high", label: "High", tone: "#fbbf24" },
  { key: "medium", label: "Medium", tone: "#fde047" },
  { key: "low", label: "Low", tone: "#4ade80" },
];

export function RemediationPolicyPanel() {
  const queryClient = useQueryClient();
  const query = useQuery({ queryKey: ["remediation-policy"], queryFn: getRemediationPolicy });
  const [policy, setPolicy] = useState<RemediationPolicy | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  useEffect(() => {
    if (query.data) setPolicy(query.data);
  }, [query.data]);

  const save = useMutation({
    mutationFn: () => updateRemediationPolicy(policy!),
    onSuccess: () => {
      setMessage("Saved");
      queryClient.invalidateQueries();
    },
    onError: () => setMessage("Save failed"),
  });
  const sweep = useMutation({
    mutationFn: runFollowups,
    onSuccess: (r) => {
      setMessage(`${r.followups} follow-up(s) sent`);
      queryClient.invalidateQueries();
    },
  });

  if (!policy) return <div className="panel panel-p sub">{query.isError ? "Could not load." : "Loading…"}</div>;
  const dirty = JSON.stringify(policy) !== JSON.stringify(query.data);
  const set = (patch: Partial<RemediationPolicy>) => {
    setPolicy({ ...policy, ...patch });
    setMessage(null);
  };
  const num = (value: string, min: number, max: number) => Math.max(min, Math.min(max, Number(value) || min));
  const tight = (days: number) => Math.max(1, Math.round(days * policy.critical_node_factor));

  return (
    <>
      <div className="panel panel-p stack">
        <span className="h2">Days to fix, from first seen</span>
        <div className="grid4">
          {BUCKETS.map((b) => (
            <div key={b.key} className="field">
              <label htmlFor={`sla-${b.key}`} style={{ color: b.tone, fontWeight: 600 }}>
                {b.label}
              </label>
              <input
                id={`sla-${b.key}`}
                className="input num"
                type="number"
                min={1}
                value={policy.sla_days[b.key]}
                onChange={(e) => set({ sla_days: { ...policy.sla_days, [b.key]: num(e.target.value, 1, 3650) } })}
              />
              {policy.critical_node_threshold > 0 && (
                <span className="sub">{tight(policy.sla_days[b.key])} on critical nodes</span>
              )}
            </div>
          ))}
        </div>
        <div className="grid3">
          <div className="field">
            <label htmlFor="sla-node">Critical node = criticality ≥ (0 = off)</label>
            <input id="sla-node" className="input num" type="number" min={0} max={10} value={policy.critical_node_threshold} onChange={(e) => set({ critical_node_threshold: num(e.target.value, 0, 10) })} />
          </div>
          <div className="field">
            <label htmlFor="sla-factor">Critical nodes get this share of the days (%)</label>
            <input id="sla-factor" className="input num" type="number" min={10} max={100} step={5} value={Math.round(policy.critical_node_factor * 100)} onChange={(e) => set({ critical_node_factor: num(e.target.value, 10, 100) / 100 })} />
          </div>
          <div className="field">
            <label htmlFor="sla-soon">"Due soon" = days left ≤</label>
            <input id="sla-soon" className="input num" type="number" min={0} value={policy.due_soon_days} onChange={(e) => set({ due_soon_days: num(e.target.value, 0, 365) })} />
          </div>
        </div>
      </div>

      <div className="panel panel-p stack">
        <span className="h2">Automatic</span>
        <div className="togline" style={{ alignItems: "center", paddingTop: 0 }}>
          <Toggle checked={policy.auto_close} label="Close automatically" onChange={(v) => set({ auto_close: v })} />
          <div className="tx">
            <b>Close when a rescan no longer finds it</b>
            <p>Per host, by a full scan with the same scan policy. Reopens if it comes back.</p>
          </div>
        </div>
        <div className="togline" style={{ alignItems: "center" }}>
          <Toggle checked={policy.close_across_policies} label="Close across scan policies" onChange={(v) => set({ close_across_policies: v })} />
          <div className="tx">
            <b>Let a different scan policy confirm a fix</b>
            <p>Off: a discovery or compliance scan of the host cannot close what a full scan found.</p>
          </div>
        </div>
        <div className="row">
          <div className="grow">
            <div style={{ fontSize: 13.5, fontWeight: 500 }}>Vendor follow-up every</div>
            <div className="sub">For "Solution not available" with a vendor named: the owner is emailed and the follow-up logged.</div>
          </div>
          <input className="input num" style={{ width: 80 }} type="number" min={1} aria-label="Follow-up interval in days" value={policy.followup_interval_days} onChange={(e) => set({ followup_interval_days: num(e.target.value, 1, 365) })} />
          <span className="sub">days</span>
          <button className="btn btn-ghost btn-sm" disabled={sweep.isPending} onClick={() => sweep.mutate()}>
            Run now
          </button>
        </div>
      </div>

      <div className="panel panel-p row" style={{ position: "sticky", bottom: 12 }}>
        <span className="sub grow">{message ?? (dirty ? "Unsaved changes" : "No changes")}</span>
        <button className="btn btn-primary" disabled={!dirty || save.isPending} onClick={() => save.mutate()}>
          {save.isPending ? "Saving…" : "Save"}
        </button>
      </div>
    </>
  );
}
