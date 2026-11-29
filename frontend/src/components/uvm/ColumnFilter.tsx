import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Icon } from "./Icon";

/** Per-column filters for a client-side table: click a column's funnel, type to match text,
 *  or tick values (with counts) - like a spreadsheet's column filter. */

export type ColumnFilterState = Record<string, { text?: string; values?: string[] }>;

const SOLUTION_LABEL: Record<string, string> = {
  solution_available: "Solution available – rollout pending",
  solution_not_available: "Solution not available",
  no_remark: "No remark",
  resolved: "Resolved",
};

/** The filterable text of a cell. Arrays become several values. */
export function cellValues(row: Record<string, unknown>, key: string): string[] {
  const r = row as Record<string, any>;
  const v = (x: unknown): string[] =>
    x == null || x === "" ? [] : Array.isArray(x) ? x.map(String) : [typeof x === "boolean" ? (x ? "Yes" : "No") : String(x)];
  switch (key) {
    case "severity":
      return v(r.max_severity ?? r.normalized_severity).map((s) => s[0].toUpperCase() + s.slice(1));
    case "priority_bucket":
      return [r.priority_bucket ? r.priority_bucket[0].toUpperCase() + r.priority_bucket.slice(1) : "Not scored"];
    case "rated_by": {
      if (r.risk_score == null) return ["Not scored"];
      return [r.score_breakdown?.cve_profile?.rating_source === "crowdstrike" ? "CrowdStrike" : "Public"];
    }
    case "cvss_v3_base_score":
      return v(r.max_cvss_v3 ?? r.cvss_v3_score);
    case "cvss_v2_base_score":
      return v(r.max_cvss_v2 ?? r.cvss_v2_score);
    case "cve":
    case "cve_count":
      return key === "cve_count" ? v(r.cve_list?.length ?? 0) : v(r.cve_list);
    case "solution_status":
      return [SOLUTION_LABEL[r.solution_status] ?? r.solution_status ?? ""].filter(Boolean);
    case "risk_score":
      return r.risk_score == null ? ["Not scored"] : [String(Math.round(r.risk_score))];
    case "epss_score":
      return r.epss_score == null ? [] : [`${(r.epss_score * 100).toFixed(1)}%`];
    case "is_kev":
      return [r.is_kev ? "Yes" : "No"];
    case "host":
      return v(r.host_fqdn ?? r.host_ip ?? r.netbios_name);
    case "name":
    case "plugin_name":
      return v(r.plugin_name ?? r.vulnerability_name);
    case "last_scanned_at":
      return [r.last_scanned_at ? new Date(r.last_scanned_at).toLocaleDateString() : "Never"];
    case "last_credentialed":
      return [r.last_credentialed == null ? "Unknown" : r.last_credentialed ? "Yes" : "No"];
    case "vulnerabilities":
      return (r.severity_counts ?? []).filter((c: { count: number }) => c.count > 0).map((c: { key: string }) => c.key[0].toUpperCase() + c.key.slice(1));
    case "node_criticality":
      return v(r.node_criticality);
    case "age":
      return r.first_seen_at ? [`${Math.max(0, Math.floor((Date.now() - new Date(r.first_seen_at).getTime()) / 86400000))}d`] : [];
    default:
      if (key.startsWith("cf.")) return v(r.custom_fields?.[key.slice(3)]);
      if (key in r) return v(r[key]);
      if (r.custom_field_values && key in r.custom_field_values) return v(r.custom_field_values[key]);
      if (r.custom_fields && key in r.custom_fields) return v(r.custom_fields[key]);
      return [];
  }
}

export function applyColumnFilters<T>(rows: T[], filters: ColumnFilterState, except?: string): T[] {
  const active = Object.entries(filters).filter(([k, f]) => k !== except && (f.text?.trim() || f.values?.length));
  if (active.length === 0) return rows;
  return rows.filter((row) =>
    active.every(([key, f]) => {
      const vals = cellValues(row as Record<string, unknown>, key);
      if (f.values?.length && !vals.some((x) => f.values!.includes(x))) return false;
      const t = f.text?.trim().toLowerCase();
      if (t && !vals.some((x) => x.toLowerCase().includes(t))) return false;
      return true;
    })
  );
}

export function ColumnFilterButton<T>({ columnKey, label, rows, loadOptions, filters, onChange }: {
  columnKey: string;
  label: string;
  /** Client-side tables: the rows, so the value list matches what is on screen. */
  rows?: T[];
  /** Server-side tables: fetches the column's values (with counts) under the other filters. */
  loadOptions?: () => Promise<{ value: string; count: number }[]>;
  filters: ColumnFilterState;
  onChange: (next: ColumnFilterState) => void;
}) {
  const [open, setOpen] = useState(false);
  const [find, setFind] = useState("");
  const btn = useRef<HTMLButtonElement>(null);
  const box = useRef<HTMLDivElement>(null);
  const current = filters[columnKey] ?? {};
  const activeNow = Boolean(current.text?.trim() || current.values?.length);

  const [remote, setRemote] = useState<[string, number][] | null>(null);
  useEffect(() => {
    if (!open || !loadOptions) return;
    let alive = true;
    setRemote(null);
    loadOptions().then((list) => alive && setRemote(list.map((x) => [String(x.value), x.count]))).catch(() => alive && setRemote([]));
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, JSON.stringify(filters)]);

  const options = useMemo(() => {
    if (!open) return [];
    if (loadOptions) return remote ?? [];
    const counts = new Map<string, number>();
    for (const row of applyColumnFilters(rows ?? [], filters, columnKey)) {
      for (const x of new Set(cellValues(row as Record<string, unknown>, columnKey))) counts.set(x, (counts.get(x) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  }, [open, rows, filters, columnKey, loadOptions, remote]);

  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      if (!box.current?.contains(e.target as Node) && !btn.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);

  const set = (patch: { text?: string; values?: string[] }) => {
    const next = { ...filters, [columnKey]: { ...current, ...patch } };
    if (!next[columnKey].text?.trim() && !next[columnKey].values?.length) delete next[columnKey];
    onChange(next);
  };
  const toggle = (value: string) => {
    const values = current.values ?? [];
    set({ values: values.includes(value) ? values.filter((x) => x !== value) : [...values, value] });
  };

  const rect = btn.current?.getBoundingClientRect();
  const shown = options.filter(([x]) => !find || x.toLowerCase().includes(find.toLowerCase())).slice(0, 300);

  return (
    <>
      <button ref={btn} type="button" aria-label={`Filter ${label}`} title={`Filter ${label}`}
        onClick={(e) => { e.stopPropagation(); setOpen(!open); }}
        style={{ marginLeft: 4, padding: 2, borderRadius: 4, verticalAlign: "middle", lineHeight: 0,
          color: activeNow ? "#94b6e3" : "var(--fg-4)", background: activeNow ? "rgba(148,182,227,.12)" : "transparent" }}>
        <Icon name="filter" size={12} strokeWidth={2} />
      </button>
      {open && rect && createPortal(
        <div ref={box} className="panel" onClick={(e) => e.stopPropagation()}
          style={{ position: "fixed", top: Math.min(rect.bottom + 6, window.innerHeight - 380), left: Math.min(rect.left, window.innerWidth - 300),
            width: 280, zIndex: 1400, padding: 10, boxShadow: "0 12px 32px rgba(0,0,0,.45)", textTransform: "none", letterSpacing: 0, fontWeight: 400 }}>
          <div className="cap" style={{ marginBottom: 6 }}>{label}</div>
          <input className="input input-sm" autoFocus placeholder="Contains…" value={current.text ?? ""}
            onChange={(e) => set({ text: e.target.value })} style={{ width: "100%", marginBottom: 8 }} aria-label={`${label} contains`} />
          {options.length > 8 && (
            <input className="input input-sm" placeholder="Find a value" value={find} onChange={(e) => setFind(e.target.value)}
              style={{ width: "100%", marginBottom: 6 }} aria-label="Find a value" />
          )}
          <div style={{ maxHeight: 220, overflow: "auto", display: "flex", flexDirection: "column", gap: 2 }}>
            {loadOptions && remote === null && <span className="sub">Loading values…</span>}
            {shown.length === 0 && !(loadOptions && remote === null) && <span className="sub">No values</span>}
            {shown.map(([value, count]) => (
              <label key={value} className="row" style={{ gap: 8, fontSize: 13, padding: "3px 4px", borderRadius: 6, cursor: "pointer" }}>
                <input type="checkbox" checked={(current.values ?? []).includes(value)} onChange={() => toggle(value)} />
                <span className="grow" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={value}>{value}</span>
                <span className="sub num">{count}</span>
              </label>
            ))}
          </div>
          <div className="row" style={{ marginTop: 8 }}>
            <button className="link" style={{ fontSize: 12 }} onClick={() => { const n = { ...filters }; delete n[columnKey]; onChange(n); }}>Clear</button>
            <button className="btn btn-sm right" onClick={() => setOpen(false)}>Done</button>
          </div>
        </div>,
        document.body
      )}
    </>
  );
}

/** Active column filters as removable chips. */
export function ColumnFilterChips({ filters, labels, onChange }: {
  filters: ColumnFilterState;
  labels: Record<string, string>;
  onChange: (next: ColumnFilterState) => void;
}) {
  const entries = Object.entries(filters).filter(([, f]) => f.text?.trim() || f.values?.length);
  if (entries.length === 0) return null;
  return (
    <div className="row wrap" style={{ gap: 6, padding: "8px 12px", borderBottom: "1px solid var(--line)" }}>
      {entries.map(([key, f]) => (
        <span key={key} className="chip chip-out" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          {labels[key] ?? key}: {[f.text?.trim() && `“${f.text.trim()}”`, ...(f.values ?? [])].filter(Boolean).join(", ")}
          <button aria-label={`Remove ${labels[key] ?? key} filter`} onClick={() => { const n = { ...filters }; delete n[key]; onChange(n); }} style={{ lineHeight: 0 }}>
            <Icon name="x" size={12} />
          </button>
        </span>
      ))}
      <button className="link" style={{ fontSize: 12 }} onClick={() => onChange({})}>Clear all</button>
    </div>
  );
}
