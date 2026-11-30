import { useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Icon } from "../components/uvm/Icon";
import { Toggle, Tone, Pager, usePaged } from "../components/uvm/kit";
import {
  EXCEPTION_TEMPLATE_URL,
  deleteExceptionRecord,
  getExceptionFields,
  getServiceNow,
  listExceptions,
  previewExceptionImport,
  runExceptionImport,
  saveExceptionRecord,
  saveServiceNow,
  syncServiceNow,
  testServiceNow,
  type ImportPreview,
  type ImportResult,
  type RiskExceptionInput,
  type RiskExceptionRecord,
} from "../api/client";

/**
 * Exceptions (SOD) — accepted risks, where they come from, and what they cover.
 *
 * Three ways in, one register: by hand, from a spreadsheet (the default template, or any
 * register with its columns mapped once), and from ServiceNow. All upsert on the SOD
 * reference, so the first load can be a spreadsheet and every later change ServiceNow.
 */

type Tab = "register" | "import" | "servicenow";
type Filter = "in_force" | "expiring" | "inactive" | "all";

const csv = (value: string) => value.split(",").map((v) => v.trim()).filter(Boolean);
const day = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString() : "—");

function scopeText(e: RiskExceptionRecord): string {
  const s = e.scope;
  return [
    s.cves?.length ? s.cves.join(", ") : "",
    s.plugin_ids?.length ? `plugin ${s.plugin_ids.join(", ")}` : "",
    s.name_contains ? `“${s.name_contains}”` : "",
    s.hosts?.length ? `${s.hosts.length} host(s)` : "",
    s.node_types?.length ? s.node_types.join(", ") : "",
    s.lobs?.length ? s.lobs.join(", ") : "",
    s.group_keys?.length ? `${s.group_keys.length} vulnerability(ies)` : "",
  ]
    .filter(Boolean)
    .join(" · ");
}

function statusTone(e: RiskExceptionRecord): [string, string] {
  if (e.status !== "approved") return ["off", e.status[0].toUpperCase() + e.status.slice(1)];
  if (!e.in_force) return ["off", "Expired"];
  if (e.expiring_soon) return ["high", "Expiring soon"];
  return ["low", "In force"];
}

const EMPTY: RiskExceptionInput & { cvesText: string; hostsText: string; nodesText: string; lobsText: string } = {
  reference: "", title: "", status: "approved", reason: "", approver: "", expires_at: null,
  name_contains: "", cvesText: "", hostsText: "", nodesText: "", lobsText: "",
};

function Register({ onImport }: { onImport: () => void }) {
  const queryClient = useQueryClient();
  const query = useQuery({ queryKey: ["exceptions"], queryFn: listExceptions });
  const [filter, setFilter] = useState<Filter>("in_force");
  const [search, setSearch] = useState("");
  const [approval, setApproval] = useState("");
  const [source, setSource] = useState("");
  const [form, setForm] = useState<typeof EMPTY | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ["exceptions"] });
    queryClient.invalidateQueries({ queryKey: ["ciso"] });
    queryClient.invalidateQueries({ queryKey: ["deadlines"] });
  };
  const save = useMutation({
    mutationFn: () =>
      saveExceptionRecord({
        reference: form!.reference, title: form!.title, status: form!.status, reason: form!.reason,
        approver: form!.approver, expires_at: form!.expires_at ? new Date(form!.expires_at).toISOString() : null,
        name_contains: form!.name_contains, cves: csv(form!.cvesText), hosts: csv(form!.hostsText),
        node_types: csv(form!.nodesText), lobs: csv(form!.lobsText),
      }),
    onSuccess: () => { setForm(null); setError(null); refresh(); },
    onError: (e: any) => setError(e?.response?.data?.detail ?? "Could not save"),
  });
  const remove = useMutation({ mutationFn: deleteExceptionRecord, onSuccess: refresh });

  const all = query.data ?? [];
  const counts = {
    in_force: all.filter((e) => e.in_force).length,
    expiring: all.filter((e) => e.in_force && e.expiring_soon).length,
    inactive: all.filter((e) => !e.in_force).length,
    all: all.length,
  };
  const needle = search.trim().toLowerCase();
  const rows = all.filter((e) => {
    if (approval && e.status !== approval) return false;
    if (source && e.source !== source) return false;
    if (filter === "in_force" && !e.in_force) return false;
    if (filter === "expiring" && !(e.in_force && e.expiring_soon)) return false;
    if (filter === "inactive" && e.in_force) return false;
    return !needle || [e.reference, e.title, e.reason, e.approver, scopeText(e)].some((v) => v?.toLowerCase().includes(needle));
  });
  const { pageRows, pager } = usePaged(rows, [filter, search, approval, source]);

  const edit = (e?: RiskExceptionRecord) => {
    setError(null);
    setForm(
      e
        ? {
            reference: e.reference, title: e.title ?? "", status: e.status, reason: e.reason ?? "",
            approver: e.approver ?? "", expires_at: e.expires_at ? e.expires_at.slice(0, 10) : null,
            name_contains: e.scope.name_contains ?? "", cvesText: (e.scope.cves ?? []).join(", "),
            hostsText: (e.scope.hosts ?? []).join(", "), nodesText: (e.scope.node_types ?? []).join(", "),
            lobsText: (e.scope.lobs ?? []).join(", "),
          }
        : { ...EMPTY }
    );
  };

  return (
    <>
      {form && (
        <div className="panel panel-p stack">
          <span className="h2">{all.some((e) => e.reference === form.reference) ? "Edit exception" : "New exception"}</span>
          <div className="grid4">
            <div className="field"><label htmlFor="ex-ref">SOD reference</label><input id="ex-ref" className="input" value={form.reference} onChange={(e) => setForm({ ...form, reference: e.target.value })} /></div>
            <div className="field"><label htmlFor="ex-status">Status</label>
              <select id="ex-status" className="input" value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })}>
                {["approved", "pending", "rejected", "withdrawn"].map((s) => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
              </select></div>
            <div className="field"><label htmlFor="ex-appr">Approved by</label><input id="ex-appr" className="input" value={form.approver ?? ""} onChange={(e) => setForm({ ...form, approver: e.target.value })} /></div>
            <div className="field"><label htmlFor="ex-exp">Expires</label><input id="ex-exp" className="input" type="date" value={form.expires_at ?? ""} onChange={(e) => setForm({ ...form, expires_at: e.target.value || null })} /></div>
          </div>
          <span className="cap">Covers — every field you fill in must match</span>
          <div className="grid3">
            <div className="field"><label htmlFor="ex-cves">CVEs</label><input id="ex-cves" className="input num" value={form.cvesText} onChange={(e) => setForm({ ...form, cvesText: e.target.value })} /></div>
            <div className="field"><label htmlFor="ex-hosts">Hosts / IPs</label><input id="ex-hosts" className="input num" value={form.hostsText} onChange={(e) => setForm({ ...form, hostsText: e.target.value })} /></div>
            <div className="field"><label htmlFor="ex-name">Vulnerability name contains</label><input id="ex-name" className="input" value={form.name_contains ?? ""} onChange={(e) => setForm({ ...form, name_contains: e.target.value })} /></div>
            <div className="field"><label htmlFor="ex-nodes">Node types</label><input id="ex-nodes" className="input" value={form.nodesText} onChange={(e) => setForm({ ...form, nodesText: e.target.value })} /></div>
            <div className="field"><label htmlFor="ex-lobs">LOBs</label><input id="ex-lobs" className="input" value={form.lobsText} onChange={(e) => setForm({ ...form, lobsText: e.target.value })} /></div>
            <div className="field"><label htmlFor="ex-title">Title</label><input id="ex-title" className="input" value={form.title ?? ""} onChange={(e) => setForm({ ...form, title: e.target.value })} /></div>
          </div>
          <div className="field"><label htmlFor="ex-reason">Justification</label><textarea id="ex-reason" className="input" rows={2} value={form.reason ?? ""} onChange={(e) => setForm({ ...form, reason: e.target.value })} /></div>
          <div className="row">
            <span className="sub grow" style={{ color: error ? "#fca5a5" : undefined }}>{error}</span>
            <button className="btn btn-ghost" onClick={() => setForm(null)}>Cancel</button>
            <button className="btn btn-primary" disabled={!form.reference.trim() || save.isPending} onClick={() => save.mutate()}>{save.isPending ? "Saving…" : "Save"}</button>
          </div>
        </div>
      )}

      <div className="tablewrap">
        <div className="tbar" style={{ flexWrap: "wrap" }}>
          <div className="seg">
            {([["in_force", "In force"], ["expiring", "Expiring ≤30d"], ["inactive", "Expired / not approved"], ["all", "All"]] as [Filter, string][]).map(([k, label]) => (
              <button key={k} aria-pressed={filter === k} onClick={() => setFilter(k)}>
                {label}<span className="num" style={{ marginLeft: 6, opacity: 0.75 }}>{counts[k]}</span>
              </button>
            ))}
          </div>
          <select className="sel right" value={approval} onChange={(e) => setApproval(e.target.value)} aria-label="Filter by approval status">
            <option value="">Any approval</option>
            {["approved", "pending", "rejected", "withdrawn"].map((v) => <option key={v} value={v}>{v[0].toUpperCase() + v.slice(1)}</option>)}
          </select>
          <select className="sel" value={source} onChange={(e) => setSource(e.target.value)} aria-label="Filter by source">
            <option value="">Any source</option>
            <option value="manual">Manual</option>
            <option value="upload">Upload</option>
            <option value="servicenow">ServiceNow</option>
          </select>
          <input className="input input-sm" style={{ maxWidth: 220 }} placeholder="Search" aria-label="Search exceptions" value={search} onChange={(e) => setSearch(e.target.value)} />
          <button className="btn btn-primary btn-sm" onClick={() => edit()}><Icon name="plus" size={14} /> New</button>
        </div>
        <div className="tscroll" style={{ maxHeight: "calc(100vh - 290px)" }}>
          <table>
            <thead>
              <tr>
                <th style={{ textAlign: "left" }}>Reference</th>
                <th style={{ textAlign: "left" }}>Covers</th>
                <th>Vulns covered</th>
                <th style={{ textAlign: "left" }}>Approved by</th>
                <th>Expires</th>
                <th>State</th>
                <th>Source</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {pageRows.map((e) => {
                const [tone, label] = statusTone(e);
                return (
                  <tr key={e.id}>
                    <td className="wrapcell" style={{ padding: "9px 14px", maxWidth: 280 }}>
                      <b style={{ fontWeight: 600 }}>{e.reference}</b>
                      {(e.title || e.reason) && <div className="sub">{e.title || e.reason}</div>}
                    </td>
                    <td className="wrapcell sub" style={{ color: "var(--fg-2)", maxWidth: 340 }}>{scopeText(e) || "—"}</td>
                    <td className="num" style={{ textAlign: "center" }}>{e.covered_vulnerabilities || "—"}</td>
                    <td>{e.approver ?? "—"}</td>
                    <td className="num" style={{ textAlign: "center" }}>{e.expires_at ? day(e.expires_at) : "No expiry"}</td>
                    <td style={{ textAlign: "center" }}><Tone tone={tone}>{label}</Tone></td>
                    <td style={{ textAlign: "center" }} className="sub">{e.source === "servicenow" ? "ServiceNow" : e.source === "upload" ? "Upload" : "Manual"}</td>
                    <td style={{ textAlign: "right", paddingRight: 12, whiteSpace: "nowrap" }}>
                      <button aria-label={`Edit ${e.reference}`} onClick={() => edit(e)}><Icon name="pencil" size={15} /></button>{" "}
                      <button aria-label={`Delete ${e.reference}`} onClick={() => { if (window.confirm(`Delete exception ${e.reference}? This cannot be undone.`)) remove.mutate(e.id); }}><Icon name="trash" size={15} /></button>
                    </td>
                  </tr>
                );
              })}
              {rows.length === 0 && <tr><td colSpan={8} className="empty">{query.isLoading ? "Loading…" : all.length ? "None in this view." : (
                <div className="stack" style={{ alignItems: "center", gap: 10, padding: "20px 0" }}>
                  <span>No exceptions yet.</span>
                  <span className="row" style={{ gap: 8 }}>
                    <button className="btn btn-primary btn-sm" onClick={onImport}>Import SOD register</button>
                    <button className="btn btn-sm" onClick={() => edit()}>Add one</button>
                  </span>
                </div>
              )}</td></tr>}
            </tbody>
          </table>
        </div>
        <div className="tfoot"><Pager {...pager} label="exceptions" /></div>
      </div>
    </>
  );
}

function ImportPanel() {
  const queryClient = useQueryClient();
  const fieldsQuery = useQuery({ queryKey: ["exception-fields"], queryFn: getExceptionFields });
  const fileRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [mapping, setMapping] = useState<Record<string, string>>({});
  const [result, setResult] = useState<ImportResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useMutation({
    mutationFn: previewExceptionImport,
    onSuccess: (p) => { setPreview(p); setMapping(p.suggested_mapping); setResult(null); setError(null); },
    onError: (e: any) => setError(e?.response?.data?.detail ?? "Could not read the file"),
  });
  const run = useMutation({
    mutationFn: () => runExceptionImport(file!, mapping),
    onSuccess: (r) => { setResult(r); setError(null); queryClient.invalidateQueries({ queryKey: ["exceptions"] }); },
    onError: (e: any) => setError(e?.response?.data?.detail ?? "Import failed"),
  });

  const fields = fieldsQuery.data ?? [];
  const mappedCount = Object.values(mapping).filter(Boolean).length;

  return (
    <>
      <div className="panel panel-p row wrap">
        <div className="grow">
          <div className="h2">Import an SOD register</div>
          <div className="sub">Excel or CSV. Use the template, or map your own columns once below.</div>
        </div>
        <a className="btn btn-ghost" href={EXCEPTION_TEMPLATE_URL} download><Icon name="ext" size={14} /> Download template</a>
        <button className="btn btn-primary" onClick={() => fileRef.current?.click()} disabled={load.isPending}><Icon name="upload" size={14} /> {load.isPending ? "Reading…" : "Choose file"}</button>
        <input ref={fileRef} type="file" accept=".xlsx,.xlsm,.csv" hidden onChange={(e) => { const f = e.target.files?.[0]; if (f) { setFile(f); load.mutate(f); } e.target.value = ""; }} />
      </div>
      {error && <div className="sub" style={{ color: "#fca5a5" }}>{error}</div>}

      {preview && file && (
        <div className="panel panel-p stack">
          <div className="row">
            <span className="h2 grow">{file.name} · {preview.rows} row(s)</span>
            <span className="sub">{mappedCount} of {fields.length} fields mapped</span>
          </div>
          <div className="grid3">
            {fields.map((f) => (
              <div key={f.key} className="field" title={f.help}>
                <label htmlFor={`map-${f.key}`}>{f.label}{f.required ? " *" : ""}</label>
                <select id={`map-${f.key}`} className="input input-sm" value={mapping[f.key] ?? ""} style={{ borderColor: mapping[f.key] ? "#4ade80" : f.required ? "#f87171" : undefined }}
                  onChange={(e) => setMapping({ ...mapping, [f.key]: e.target.value })}>
                  <option value="">— not in file —</option>
                  {preview.columns.map((c) => <option key={c} value={c}>{c}</option>)}
                </select>
              </div>
            ))}
          </div>
          {preview.sample.length > 0 && (
            <div className="tscroll" style={{ maxHeight: 200, minHeight: 0, border: "1px solid var(--line)", borderRadius: 10 }}>
              <table>
                <thead><tr>{preview.columns.map((c) => <th key={c} style={{ textAlign: "left" }}>{c}</th>)}</tr></thead>
                <tbody>{preview.sample.map((r, i) => <tr key={i}>{preview.columns.map((c) => <td key={c} style={{ padding: "6px 12px" }}>{r[c]}</td>)}</tr>)}</tbody>
              </table>
            </div>
          )}
          <div className="row">
            <span className="sub grow">Rows upsert on SOD reference — importing the same register again updates it.</span>
            <button className="btn btn-primary" disabled={!mapping.reference || run.isPending} onClick={() => run.mutate()}>{run.isPending ? "Importing…" : `Import ${preview.rows} row(s)`}</button>
          </div>
          {result && (
            <div className="stack" style={{ gap: 6 }}>
              <div className="row wrap" style={{ gap: 8 }}>
                <Tone tone="low">{result.created} created</Tone><Tone tone="info">{result.updated} updated</Tone>
                {result.skipped > 0 && <Tone tone="high">{result.skipped} skipped</Tone>}
              </div>
              {result.errors.map((e) => <div key={e} className="sub">{e}</div>)}
            </div>
          )}
        </div>
      )}
    </>
  );
}

function ServiceNowPanel() {
  const queryClient = useQueryClient();
  const query = useQuery({ queryKey: ["servicenow"], queryFn: getServiceNow });
  const fieldsQuery = useQuery({ queryKey: ["exception-fields"], queryFn: getExceptionFields });
  const s = query.data;
  const [form, setForm] = useState({ instance_url: "", username: "", password: "", table: "", query: "", interval_hours: 24, enabled: false });
  const [map, setMap] = useState<Record<string, string>>({});
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    if (!s) return;
    setForm({ instance_url: s.instance_url, username: s.username, password: "", table: s.table, query: s.query, interval_hours: s.interval_hours, enabled: s.enabled });
    setMap(s.field_map);
  }, [s]);

  const refresh = () => queryClient.invalidateQueries({ queryKey: ["servicenow"] });
  const fail = (e: any) => setMessage({ ok: false, text: e?.response?.data?.detail ?? "Request failed" });
  const save = useMutation({
    mutationFn: () => saveServiceNow({ ...form, password: form.password || undefined, field_map: map }),
    onSuccess: () => { setMessage({ ok: true, text: "Saved" }); refresh(); },
    onError: fail,
  });
  const test = useMutation({ mutationFn: testServiceNow, onSuccess: (r) => setMessage({ ok: r.ok, text: r.detail }), onError: fail });
  const sync = useMutation({
    mutationFn: syncServiceNow,
    onSuccess: () => { refresh(); queryClient.invalidateQueries({ queryKey: ["exceptions"] }); },
    onError: fail,
  });

  if (!s) return <div className="panel panel-p sub">Loading…</div>;
  const last = s.last_sync;

  return (
    <>
      <div className="panel panel-p stack">
        <div className="row">
          <span className="h2 grow">Connection</span>
          <Toggle checked={form.enabled} label="Sync automatically" onChange={(v) => setForm({ ...form, enabled: v })} />
          <span className="sub">every</span>
          <input className="input input-sm num" style={{ width: 64 }} type="number" min={1} max={168} aria-label="Sync interval hours" value={form.interval_hours} onChange={(e) => setForm({ ...form, interval_hours: Number(e.target.value) })} />
          <span className="sub">h</span>
        </div>
        <div className="grid3">
          <div className="field"><label htmlFor="sn-url">Instance URL</label><input id="sn-url" className="input" placeholder="https://yourco.service-now.com" value={form.instance_url} onChange={(e) => setForm({ ...form, instance_url: e.target.value })} /></div>
          <div className="field"><label htmlFor="sn-user">User</label><input id="sn-user" className="input" autoComplete="off" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} /></div>
          <div className="field"><label htmlFor="sn-pass">Password</label><input id="sn-pass" className="input" type="password" autoComplete="new-password" placeholder={s.password.configured ? `set, ends ${s.password.hint}` : ""} value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} /></div>
          <div className="field"><label htmlFor="sn-table">Table</label><input id="sn-table" className="input num" placeholder="u_sod_exception" value={form.table} onChange={(e) => setForm({ ...form, table: e.target.value })} /></div>
          <div className="field" style={{ gridColumn: "span 2" }}><label htmlFor="sn-q">Filter (sysparm_query, optional)</label><input id="sn-q" className="input num" placeholder="active=true^u_category=vulnerability" value={form.query} onChange={(e) => setForm({ ...form, query: e.target.value })} /></div>
        </div>
      </div>
      <div className="panel panel-p stack">
        <div><span className="h2">Field mapping</span><div className="sub">ServiceNow column for each template field. SOD Reference is required.</div></div>
        <div className="grid3">
          {(fieldsQuery.data ?? []).map((f) => (
            <div key={f.key} className="field">
              <label htmlFor={`sn-${f.key}`}>{f.label}{f.required ? " *" : ""}</label>
              <input id={`sn-${f.key}`} className="input input-sm num" placeholder="column name" value={map[f.key] ?? ""} onChange={(e) => setMap({ ...map, [f.key]: e.target.value.trim() })} />
            </div>
          ))}
        </div>
      </div>
      <div className="panel panel-p row wrap">
        <span className="sub grow" style={{ color: message ? (message.ok ? "#4ade80" : "#fca5a5") : undefined }}>
          {message?.text ?? (last ? (last.status === "failed" ? `Last sync failed: ${last.error}` : `Last sync ${last.finished_at ? new Date(last.finished_at).toLocaleString() : ""}: ${last.records ?? 0} records, ${last.created} created, ${last.updated} updated, ${last.skipped} skipped`) : "Never synced")}
        </span>
        <button className="btn" disabled={test.isPending} onClick={() => test.mutate()}>{test.isPending ? "Testing…" : "Test"}</button>
        <button className="btn" disabled={sync.isPending} onClick={() => sync.mutate()}>{sync.isPending ? "Syncing…" : "Sync now"}</button>
        <button className="btn btn-primary" disabled={save.isPending} onClick={() => save.mutate()}>Save</button>
      </div>
    </>
  );
}

export function ExceptionsPage() {
  const [tab, setTab] = useState<Tab>("register");
  const query = useQuery({ queryKey: ["exceptions"], queryFn: listExceptions });
  const covered = useMemo(() => (query.data ?? []).reduce((n, e) => n + (e.in_force ? e.covered_vulnerabilities : 0), 0), [query.data]);

  return (
    <div className="stack">
      <div className="row wrap">
        <div className="grow">
          <div className="sub">{covered.toLocaleString()} open vulnerabilities covered — not counted as overdue.</div>
        </div>
        <div className="seg">
          {([["register", "Register"], ["import", "Import"], ["servicenow", "ServiceNow"]] as [Tab, string][]).map(([k, label]) => (
            <button key={k} aria-pressed={tab === k} onClick={() => setTab(k)}>{label}</button>
          ))}
        </div>
      </div>
      {tab === "register" && <Register onImport={() => setTab("import")} />}
      {tab === "import" && <ImportPanel />}
      {tab === "servicenow" && <ServiceNowPanel />}
    </div>
  );
}
