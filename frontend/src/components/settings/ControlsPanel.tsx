import { useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Icon } from "../uvm/Icon";
import { RescoreButton, Toggle, Tone } from "../uvm/kit";
import {
  CONTROLS_TEMPLATE_URL,
  importControls,
  deleteControl,
  getControlOptions,
  listControls,
  saveControl,
  type CompensatingControl,
  type CompensatingControlInput,
} from "../../api/client";

/**
 * Compensating controls — a control in front of a weakness lowers the score of what it
 * covers. A control must say what it covers (node type, LOB, CVE or finding name), how much
 * it takes off, and when it has to be re-checked; past that date it stops applying.
 */

const EMPTY: CompensatingControlInput = {
  name: "",
  description: "",
  reduction_pct: 20,
  scope: { node_types: [], lobs: [], cves: [], plugin_ids: [], name_contains: "" },
  is_active: true,
  review_by: null,
};

const csv = (text: string) => text.split(",").map((v) => v.trim()).filter(Boolean);

function scopeText(c: CompensatingControl): string {
  const s = c.scope;
  return [
    s.node_types.length ? `Node: ${s.node_types.join(", ")}` : "",
    s.lobs.length ? `LOB: ${s.lobs.join(", ")}` : "",
    s.cves.length ? `CVE: ${s.cves.join(", ")}` : "",
    s.plugin_ids.length ? `Plugin: ${s.plugin_ids.join(", ")}` : "",
    s.name_contains ? `Name has "${s.name_contains}"` : "",
  ]
    .filter(Boolean)
    .join(" · ");
}

export function ControlsPanel() {
  const queryClient = useQueryClient();
  const controls = useQuery({ queryKey: ["controls"], queryFn: listControls });
  const options = useQuery({ queryKey: ["control-options"], queryFn: getControlOptions });
  const [editing, setEditing] = useState<string | "new" | null>(null);
  const [form, setForm] = useState<CompensatingControlInput>(EMPTY);
  const [error, setError] = useState<string | null>(null);

  const refresh = () => queryClient.invalidateQueries({ queryKey: ["controls"] });
  const save = useMutation({
    mutationFn: () => saveControl(form, editing && editing !== "new" ? editing : undefined),
    onSuccess: () => {
      setEditing(null);
      setError(null);
      refresh();
    },
    onError: (e: any) => setError(e?.response?.data?.detail ?? "Save failed"),
  });
  const toggle = useMutation({
    mutationFn: (c: CompensatingControl) => saveControl({ ...c, is_active: !c.is_active }, c.id),
    onSuccess: refresh,
  });
  const remove = useMutation({ mutationFn: deleteControl, onSuccess: refresh });
  const fileRef = useRef<HTMLInputElement>(null);
  const [importMsg, setImportMsg] = useState<string | null>(null);
  const upload = useMutation({
    mutationFn: importControls,
    onSuccess: (r) => {
      setImportMsg(`${r.created} created, ${r.updated} updated${r.skipped ? `, ${r.skipped} skipped (${r.errors[0]})` : ""}`);
      refresh();
    },
    onError: (e: any) => setImportMsg(e?.response?.data?.detail ?? "Import failed"),
  });

  const open = (c?: CompensatingControl) => {
    setError(null);
    setEditing(c ? c.id : "new");
    setForm(c ? { name: c.name, description: c.description ?? "", reduction_pct: c.reduction_pct, scope: c.scope, is_active: c.is_active, review_by: c.review_by } : EMPTY);
  };
  const setScope = (patch: Partial<CompensatingControlInput["scope"]>) =>
    setForm({ ...form, scope: { ...form.scope, ...patch } });

  const rows = controls.data ?? [];

  return (
    <>
      <details className="db-card db-fold">
        <summary>How compensating controls work</summary>
        <div className="sub" style={{ paddingTop: 10 }}>
          A control says <b>what it protects</b> (node types, LOBs, CVEs, plugin IDs or text in the finding name — every
          field you fill must match) and <b>how much it lowers the score</b> (5–90%). Example: “Signalling firewall in front
          of STP/DRA”, node types <span className="num">STP, DRA</span>, −30%. Add one with <b>New control</b>, or fill the
          Excel template and import it (re-importing updates controls with the same name). Rescore afterwards.
        </div>
      </details>
      <div className="row wrap">
        <span className="sub grow">
          {rows.length} control{rows.length === 1 ? "" : "s"} · the largest that applies is used, never added together
          {importMsg ? ` · ${importMsg}` : ""}
        </span>
        <a className="btn btn-ghost" href={CONTROLS_TEMPLATE_URL} download><Icon name="ext" size={14} /> Template</a>
        <button className="btn btn-ghost" disabled={upload.isPending} onClick={() => fileRef.current?.click()}>
          <Icon name="upload" size={14} /> {upload.isPending ? "Importing…" : "Import"}
        </button>
        <input ref={fileRef} type="file" accept=".xlsx,.csv" hidden onChange={(e) => { const f = e.target.files?.[0]; if (f) upload.mutate(f); e.target.value = ""; }} />
        <RescoreButton />
        <button className="btn btn-primary" onClick={() => open()}>
          <Icon name="plus" size={15} /> New control
        </button>
      </div>

      {editing && (
        <div className="panel panel-p stack">
          <span className="h2">{editing === "new" ? "New control" : "Edit control"}</span>
          <div className="grid2">
            <div className="field">
              <label htmlFor="cc-name">Control</label>
              <input id="cc-name" className="input" placeholder="Signalling firewall in front of the STPs" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </div>
            <div className="grid2">
              <div className="field">
                <label htmlFor="cc-red">Lowers score by (%)</label>
                <input id="cc-red" className="input num" type="number" min={5} max={90} step={5} value={form.reduction_pct} onChange={(e) => setForm({ ...form, reduction_pct: Number(e.target.value) })} />
              </div>
              <div className="field">
                <label htmlFor="cc-review">Review by</label>
                <input id="cc-review" className="input" type="date" value={form.review_by ?? ""} onChange={(e) => setForm({ ...form, review_by: e.target.value || null })} />
              </div>
            </div>
          </div>
          <span className="cap">Covers — every field you fill in must match</span>
          <div className="grid2">
            <div className="field">
              <label htmlFor="cc-nodes">Node types</label>
              <input id="cc-nodes" className="input" list="cc-node-options" placeholder="HSS, STP" value={form.scope.node_types.join(", ")} onChange={(e) => setScope({ node_types: csv(e.target.value) })} />
              <datalist id="cc-node-options">
                {(options.data?.node_types ?? []).map((n) => (
                  <option key={n} value={n} />
                ))}
              </datalist>
            </div>
            <div className="field">
              <label htmlFor="cc-lobs">Lines of business</label>
              <input id="cc-lobs" className="input" list="cc-lob-options" value={form.scope.lobs.join(", ")} onChange={(e) => setScope({ lobs: csv(e.target.value) })} />
              <datalist id="cc-lob-options">
                {(options.data?.lobs ?? []).map((n) => (
                  <option key={n} value={n} />
                ))}
              </datalist>
            </div>
            <div className="field">
              <label htmlFor="cc-cves">CVEs</label>
              <input id="cc-cves" className="input num" placeholder="CVE-2023-20198" value={form.scope.cves.join(", ")} onChange={(e) => setScope({ cves: csv(e.target.value) })} />
            </div>
            <div className="field">
              <label htmlFor="cc-name-has">Finding name contains</label>
              <input id="cc-name-has" className="input" placeholder="Telnet" value={form.scope.name_contains} onChange={(e) => setScope({ name_contains: e.target.value })} />
            </div>
          </div>
          <div className="field">
            <label htmlFor="cc-desc">Why it lowers the risk</label>
            <textarea id="cc-desc" className="input" rows={2} value={form.description ?? ""} onChange={(e) => setForm({ ...form, description: e.target.value })} />
          </div>
          <div className="row">
            <span className="sub grow" style={{ color: error ? "#fca5a5" : undefined }}>{error}</span>
            <button className="btn btn-ghost" onClick={() => setEditing(null)}>Cancel</button>
            <button className="btn btn-primary" disabled={!form.name.trim() || save.isPending} onClick={() => save.mutate()}>
              {save.isPending ? "Saving…" : "Save control"}
            </button>
          </div>
        </div>
      )}

      <div className="panel lst">
        {rows.map((c) => (
          <div key={c.id} className="li" style={{ opacity: c.is_active && !c.expired ? 1 : 0.55 }}>
            <Toggle checked={c.is_active} label={`${c.name} active`} onChange={() => toggle.mutate(c)} />
            <div className="grow">
              <div style={{ fontWeight: 500 }}>{c.name}</div>
              <div className="sub">{scopeText(c)}</div>
            </div>
            {c.expired && <Tone tone="high">Review overdue</Tone>}
            {!c.expired && c.review_by && <span className="sub">review {c.review_by}</span>}
            <Tone tone="info" title="Vulnerabilities covered">{c.covered_vulnerabilities} covered</Tone>
            <Tone tone="low">−{c.reduction_pct}%</Tone>
            <button aria-label={`Edit ${c.name}`} onClick={() => open(c)}>
              <Icon name="pencil" size={15} />
            </button>
            <button aria-label={`Delete ${c.name}`} onClick={() => remove.mutate(c.id)}>
              <Icon name="trash" size={15} />
            </button>
          </div>
        ))}
        {rows.length === 0 && (
          <div className="empty">
            {controls.isLoading ? "Loading…" : (
              <span className="stack" style={{ alignItems: "center", gap: 10 }}>
                <span>No compensating controls yet. A control lowers the score of what it protects.</span>
                <button className="btn btn-primary btn-sm" onClick={() => open()}>Add a control</button>
              </span>
            )}
          </div>
        )}
      </div>
    </>
  );
}
