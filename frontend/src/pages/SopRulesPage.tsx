import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Icon } from "../components/uvm/Icon";
import { BucketPill, RescoreButton, Toggle } from "../components/uvm/kit";
import {
  createSopRule,
  deleteSopRule,
  listSopRules,
  updateSopRule,
  type SopRule,
} from "../api/client";

/**
 * SOP rules — house policy: "when a finding matches this, treat it as that severity".
 *
 * Each rule reads as one sentence (IF … → severity), because that is what a rule is. Rules
 * are tried in order and the first match wins, so the order number is on the row. A rule
 * re-rates the finding; scoring still runs and can move the priority at most one level
 * from what the rule says.
 */

const MATCH_TYPES: { value: string; label: string; placeholder: string }[] = [
  { value: "vulnerability_name_contains", label: "Name contains", placeholder: "Diameter" },
  { value: "cve", label: "CVE is", placeholder: "CVE-2024-3400" },
  { value: "plugin_id", label: "Plugin ID is", placeholder: "156032" },
  { value: "cpe_product", label: "Product is", placeholder: "openssl" },
];
const SEVERITIES = ["critical", "high", "medium", "low"];
const matchLabel = (value: string) => MATCH_TYPES.find((t) => t.value === value)?.label ?? value;

type Draft = {
  name: string;
  match_type: string;
  match_value: string;
  priority_bucket: string;
  rationale: string;
  priority: number;
};
const EMPTY: Draft = {
  name: "",
  match_type: "vulnerability_name_contains",
  match_value: "",
  priority_bucket: "high",
  rationale: "",
  priority: 100,
};

export function SopRulesPage() {
  const queryClient = useQueryClient();
  const query = useQuery({ queryKey: ["sop-rules"], queryFn: listSopRules });
  const [editing, setEditing] = useState<string | "new" | null>(null);
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");

  const refresh = () => queryClient.invalidateQueries({ queryKey: ["sop-rules"] });
  const save = useMutation({
    mutationFn: () => {
      const payload = { ...draft, name: draft.name.trim() || `${matchLabel(draft.match_type)} ${draft.match_value}`, rationale: draft.rationale.trim() || null, is_active: true };
      return editing && editing !== "new"
        ? updateSopRule(editing, payload)
        : createSopRule(payload as Parameters<typeof createSopRule>[0]);
    },
    onSuccess: () => {
      setEditing(null);
      setError(null);
      refresh();
    },
    onError: (e: any) => {
      const detail = e?.response?.data?.detail;
      setError(typeof detail === "string" ? detail : "Could not save the rule.");
    },
  });
  const toggle = useMutation({ mutationFn: (r: SopRule) => updateSopRule(r.id, { is_active: !r.is_active }), onSuccess: refresh });
  const remove = useMutation({ mutationFn: deleteSopRule, onSuccess: refresh });

  const open = (rule?: SopRule) => {
    setError(null);
    setEditing(rule ? rule.id : "new");
    setDraft(
      rule
        ? { name: rule.name, match_type: rule.match_type, match_value: rule.match_value, priority_bucket: rule.priority_bucket, rationale: rule.rationale ?? "", priority: rule.priority }
        : { ...EMPTY, priority: Math.max(0, ...(query.data ?? []).map((r) => r.priority)) + 10 || 100 }
    );
  };

  const needle = search.trim().toLowerCase();
  const rules = (query.data ?? [])
    .slice()
    .sort((a, b) => a.priority - b.priority)
    .filter((r) => !needle || r.name.toLowerCase().includes(needle) || r.match_value.toLowerCase().includes(needle));
  const active = (query.data ?? []).filter((r) => r.is_active).length;
  const placeholder = MATCH_TYPES.find((t) => t.value === draft.match_type)?.placeholder ?? "";

  return (
    <div className="stack">
      <div className="row wrap">
        <div className="grow">
          <div className="sect-title">SOP rules</div>
          <div className="sub" style={{ marginTop: 4 }}>
            {active} active · first match wins · scoring can move the result one level
          </div>
        </div>
        <input className="input input-sm" style={{ maxWidth: 220 }} placeholder="Search rules" aria-label="Search rules" value={search} onChange={(e) => setSearch(e.target.value)} />
        <RescoreButton />
        <button className="btn btn-primary" onClick={() => open()}>
          <Icon name="plus" size={15} /> New rule
        </button>
      </div>

      {editing && (
        <div className="panel panel-p stack">
          <span className="h2">{editing === "new" ? "New rule" : "Edit rule"}</span>
          <div className="row wrap" style={{ alignItems: "flex-end" }}>
            <div className="field" style={{ width: 190 }}>
              <label htmlFor="sop-type">If</label>
              <select id="sop-type" className="input" value={draft.match_type} onChange={(e) => setDraft({ ...draft, match_type: e.target.value })}>
                {MATCH_TYPES.map((t) => (
                  <option key={t.value} value={t.value}>{t.label}</option>
                ))}
              </select>
            </div>
            <div className="field grow" style={{ minWidth: 200 }}>
              <label htmlFor="sop-value">Value</label>
              <input id="sop-value" className="input" placeholder={placeholder} value={draft.match_value} onChange={(e) => setDraft({ ...draft, match_value: e.target.value })} />
            </div>
            <div className="field">
              <label>Then treat as</label>
              <div className="seg">
                {SEVERITIES.map((s) => (
                  <button key={s} type="button" aria-pressed={draft.priority_bucket === s} onClick={() => setDraft({ ...draft, priority_bucket: s })}>
                    {s[0].toUpperCase() + s.slice(1)}
                  </button>
                ))}
              </div>
            </div>
            <div className="field" style={{ width: 90 }}>
              <label htmlFor="sop-order">Order</label>
              <input id="sop-order" className="input num" type="number" min={0} value={draft.priority} onChange={(e) => setDraft({ ...draft, priority: Number(e.target.value) })} />
            </div>
          </div>
          <div className="grid2">
            <div className="field">
              <label htmlFor="sop-name">Rule name (optional)</label>
              <input id="sop-name" className="input" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
            </div>
            <div className="field">
              <label htmlFor="sop-why">Why (shown on matching findings)</label>
              <input id="sop-why" className="input" value={draft.rationale} onChange={(e) => setDraft({ ...draft, rationale: e.target.value })} />
            </div>
          </div>
          <div className="row">
            <span className="sub grow" style={{ color: error ? "#fca5a5" : undefined }}>{error}</span>
            <button className="btn btn-ghost" onClick={() => setEditing(null)}>Cancel</button>
            <button className="btn btn-primary" disabled={!draft.match_value.trim() || save.isPending} onClick={() => save.mutate()}>
              {save.isPending ? "Saving…" : "Save rule"}
            </button>
          </div>
        </div>
      )}

      <div className="panel lst">
        {rules.map((rule) => (
          <div key={rule.id} className="li" style={{ opacity: rule.is_active ? 1 : 0.5 }}>
            <span className="num sub" style={{ width: 34, textAlign: "right" }} title="Order — lower runs first">
              {rule.priority}
            </span>
            <Toggle checked={rule.is_active} label={`${rule.name} active`} onChange={() => toggle.mutate(rule)} />
            <div className="grow">
              <div className="row wrap" style={{ gap: 8 }}>
                <span className="sub">{matchLabel(rule.match_type)}</span>
                <span className="chip chip-out">{rule.match_value}</span>
                <span className="sub">→</span>
                <BucketPill bucket={rule.priority_bucket} />
              </div>
              <div className="sub" style={{ marginTop: 4 }}>
                {rule.name}
                {rule.rationale ? ` — ${rule.rationale}` : ""}
              </div>
            </div>
            <span className="sub num" title="Findings this rule has re-rated">
              {(rule.matched_finding_count ?? 0).toLocaleString()} matched
            </span>
            <button aria-label={`Edit ${rule.name}`} onClick={() => open(rule)}>
              <Icon name="pencil" size={15} />
            </button>
            <button aria-label={`Delete ${rule.name}`} onClick={() => remove.mutate(rule.id)}>
              <Icon name="trash" size={15} />
            </button>
          </div>
        ))}
        {rules.length === 0 && (
          <div className="empty">
            {query.isLoading ? "Loading…" : needle ? "No rules match." : (
              <span className="stack" style={{ alignItems: "center", gap: 10 }}>
                <span>No rules yet. A rule applies house policy to matching findings, e.g. "Telnet open on core → Critical".</span>
                <button className="btn btn-primary btn-sm" onClick={() => open()}>Add a rule</button>
              </span>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
