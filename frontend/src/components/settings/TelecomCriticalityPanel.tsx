import { useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Icon } from "../uvm/Icon";
import { Crit, SaveBar, Toggle, Tone } from "../uvm/kit";
import {
  CATALOG_EXPORT_URL,
  importNodeCriticality,
  getTelecomProfile,
  telecomCriticality,
  updateTelecomProfile,
  type TelecomCustomEntry,
  type TelecomEntry,
  type TelecomInventoryRow,
  type TelecomProfile,
} from "../../api/client";

/**
 * Node criticality.
 *
 * The screen is the inventory's own node types, one row each: what it is read as, and what
 * it scores. That is the whole job for most people — an inventory says "USN9810" or "HHS",
 * and somebody has to say "that is an MME". So mapping is one dropdown on the row (or one
 * click on a suggestion), and an exception is one number typed into the same row.
 *
 * How the numbers are derived (the five factors) and the catalog itself are folded away
 * underneath: needed to justify a rating, not to do the daily work.
 */

const RATINGS = [1, 2, 3, 4, 5];
const SHORT_FACTOR: Record<string, string> = {
  service_impact: "Service",
  data_sensitivity: "Data",
  exposure: "Exposure",
  control_reach: "Control",
  regulatory: "Regulatory",
};
const EMPTY_DRAFT: TelecomCustomEntry = { name: "", domain: "Custom", aliases: [], factors: {}, rationale: "" };

function RatingSelect({ value, changed, label, onChange }: { value: number; changed?: boolean; label: string; onChange: (v: number) => void }) {
  return (
    <select
      aria-label={label}
      value={value}
      onChange={(e) => onChange(Number(e.target.value))}
      className="input input-sm num"
      style={{ width: 48, padding: "0 4px", borderColor: changed ? "#60a5fa" : undefined }}
    >
      {RATINGS.map((r) => (
        <option key={r} value={r}>
          {r}
        </option>
      ))}
    </select>
  );
}

export function TelecomCriticalityPanel() {
  const queryClient = useQueryClient();
  const profileQuery = useQuery({ queryKey: ["telecom-profile"], queryFn: getTelecomProfile });
  const profile = (profileQuery.data ?? null) as TelecomProfile | null;

  const [enabled, setEnabled] = useState(true);
  const [weights, setWeights] = useState<Record<string, number>>({});
  const [peakShare, setPeakShare] = useState(0.4);
  const [ratings, setRatings] = useState<Record<string, Record<string, number>>>({});
  const [custom, setCustom] = useState<TelecomCustomEntry[]>([]);
  // Unsaved edits to the inventory table: value -> entry id (null = unmap) / 1-10 (null = clear).
  const [mapPatch, setMapPatch] = useState<Record<string, string | null>>({});
  const [rulePatch, setRulePatch] = useState<Record<string, number | null>>({});
  const [draft, setDraft] = useState<TelecomCustomEntry>(EMPTY_DRAFT);
  const [draftAliases, setDraftAliases] = useState("");
  const [filter, setFilter] = useState<"all" | "todo">("all");
  const [search, setSearch] = useState("");
  const [catalogSearch, setCatalogSearch] = useState("");
  const [saved, setSaved] = useState(false);
  const [touched, setTouched] = useState(false);

  useEffect(() => {
    if (!profile) return;
    setEnabled(profile.enabled);
    setWeights(Object.fromEntries(profile.factors.map((f) => [f.key, f.weight])));
    setPeakShare(profile.peak_share);
    setRatings(Object.fromEntries(profile.entries.map((e) => [e.id, { ...e.factors }])));
    setCustom(
      profile.entries
        .filter((e) => !e.builtin)
        .map((e) => ({ id: e.id, name: e.name, domain: e.domain, aliases: e.aliases, factors: e.factors, rationale: e.rationale }))
    );
    setMapPatch({});
    setRulePatch({});
    setTouched(false);
  }, [profile]);

  const change = () => {
    setTouched(true);
    setSaved(false);
  };

  const entryById = useMemo(
    () => new Map((profile?.entries ?? []).map((e) => [e.id, e])),
    [profile]
  );
  const factorKeys = useMemo(() => profile?.factors.map((f) => f.key) ?? [], [profile]);
  const critOf = (entry: TelecomEntry) =>
    telecomCriticality(ratings[entry.id] ?? entry.factors, weights, peakShare);

  const fileRef = useRef<HTMLInputElement>(null);
  const [uploadMsg, setUploadMsg] = useState<string | null>(null);
  const upload = useMutation({
    mutationFn: importNodeCriticality,
    onSuccess: (r) => {
      setUploadMsg(
        `Applied: ${r.mapped} mapped, ${r.overrides} overrides, ${r.custom_ratings} re-rated, ${r.unmapped} unmapped` +
          (r.errors.length ? ` · ${r.errors.length} row(s) skipped: ${r.errors[0]}` : "") + " — rescore to apply to scores."
      );
      queryClient.invalidateQueries({ queryKey: ["telecom-profile"] });
    },
    onError: (e: any) => setUploadMsg(e?.response?.data?.detail ?? "Upload failed"),
  });

  const save = useMutation({
    mutationFn: async () => {
      if (!profile) return;
      const overrides: Record<string, Record<string, number>> = {};
      for (const entry of profile.entries) {
        if (!entry.builtin || !entry.default_factors) continue;
        const edited = ratings[entry.id] ?? entry.factors;
        const diff = Object.fromEntries(
          Object.entries(edited).filter(([k, v]) => v !== entry.default_factors![k])
        );
        if (Object.keys(diff).length > 0) overrides[entry.id] = diff;
      }
      await updateTelecomProfile({
        enabled,
        factor_weights: weights,
        peak_share: peakShare,
        factor_overrides: overrides,
        custom_entries: custom.map((c) => ({ ...c, factors: (c.id && ratings[c.id]) || c.factors })),
        ...(Object.keys(mapPatch).length ? { mappings: mapPatch } : {}),
        ...(Object.keys(rulePatch).length ? { node_type_rules: rulePatch } : {}),
      });
    },
    onSuccess: () => {
      setSaved(true);
      queryClient.invalidateQueries({ queryKey: ["telecom-profile"] });
      queryClient.invalidateQueries({ queryKey: ["node-criticality-values"] });
    },
  });

  if (!profile) {
    return <div className="panel panel-p sub">{profileQuery.isError ? "Could not load." : "Loading…"}</div>;
  }

  /** A row as it would read after the unsaved edits. */
  const view = (row: TelecomInventoryRow) => {
    const mapped = row.value in mapPatch;
    const entryId = mapped ? mapPatch[row.value] : row.entry_id;
    const entry = entryId ? entryById.get(entryId) : undefined;
    const rule = row.value in rulePatch ? rulePatch[row.value] : row.rule_weight;
    const catalogCrit = entry && enabled ? critOf(entry) : null;
    return {
      entry,
      rule,
      catalogCrit,
      match: mapped ? (entryId ? "manual" : "none") : row.match,
      effective: rule ?? catalogCrit ?? profile.default_weight,
    };
  };

  const todo = profile.inventory.filter((r) => {
    const v = view(r);
    return !v.entry && v.rule == null;
  }).length;
  const needle = search.trim().toLowerCase();
  const rows = profile.inventory.filter((r) => {
    const v = view(r);
    if (filter === "todo" && (v.entry || v.rule != null)) return false;
    return !needle || r.value.toLowerCase().includes(needle) || (v.entry?.name.toLowerCase().includes(needle) ?? false);
  });

  const domains = Array.from(new Set(profile.entries.map((e) => e.domain)));
  const cNeedle = catalogSearch.trim().toLowerCase();
  const catalogRows = profile.entries.filter(
    (e) => !cNeedle || e.name.toLowerCase().includes(cNeedle) || e.domain.toLowerCase().includes(cNeedle) || e.aliases.some((a) => a.includes(cNeedle))
  );

  const addDraft = () => {
    const name = draft.name.trim();
    if (!name) return;
    const aliases = draftAliases.split(",").map((a) => a.trim()).filter(Boolean);
    setCustom((prev) => [
      ...prev,
      { ...draft, name, aliases: aliases.length ? aliases : [name], factors: Object.fromEntries(factorKeys.map((k) => [k, draft.factors[k] ?? 3])) },
    ]);
    setDraft(EMPTY_DRAFT);
    setDraftAliases("");
    change();
  };

  return (
    <>
      <div className="tablewrap">
        <div className="tbar">
          <Toggle checked={enabled} label="Use the telecom catalog" onChange={(v) => { setEnabled(v); change(); }} />
          <span style={{ fontSize: 13 }}>Telecom catalog</span>
          <div className="seg" style={{ marginLeft: 12 }}>
            <button aria-pressed={filter === "all"} onClick={() => setFilter("all")}>
              All {profile.inventory.length}
            </button>
            <button aria-pressed={filter === "todo"} onClick={() => setFilter("todo")}>
              Needs mapping {todo}
            </button>
          </div>
        {uploadMsg && <div className="sub" style={{ padding: "8px 14px", borderBottom: "1px solid var(--line)" }}>{uploadMsg}</div>}
          <a className="btn btn-ghost btn-sm right" href={CATALOG_EXPORT_URL("xlsx")} download
            title="Every inventory node type with dropdowns to map, override or re-rate it - edit and upload back">
            <Icon name="ext" size={14} /> Download Excel
          </a>
          <button className="btn btn-ghost btn-sm" disabled={upload.isPending} onClick={() => fileRef.current?.click()}
            title="Upload the edited Excel to apply mappings, overrides and ratings">
            <Icon name="upload" size={14} /> {upload.isPending ? "Applying…" : "Upload Excel"}
          </button>
          <input ref={fileRef} type="file" accept=".xlsx" hidden
            onChange={(e) => { const f = e.target.files?.[0]; if (f) upload.mutate(f); e.target.value = ""; }} />
          <input
            className="input input-sm"
            style={{ maxWidth: 220 }}
            placeholder="Search node types"
            aria-label="Search inventory node types"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <div className="tscroll" style={{ maxHeight: 560, minHeight: 0 }}>
          <table>
            <thead>
              <tr>
                <th style={{ textAlign: "left" }}>Node type in inventory</th>
                <th>Hosts</th>
                <th style={{ textAlign: "left" }}>Read as</th>
                <th>Criticality</th>
                <th style={{ textAlign: "left" }}>Override</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => {
                const v = view(row);
                return (
                  <tr key={row.value}>
                    <td style={{ padding: "9px 14px", fontWeight: 500 }}>{row.value}</td>
                    <td className="num" style={{ textAlign: "center" }}>
                      {row.host_count}
                    </td>
                    <td className="wrapcell" style={{ minWidth: 300 }}>
                      <div className="row wrap" style={{ gap: 6 }}>
                        <select
                          className="input input-sm"
                          style={{ width: 250 }}
                          aria-label={`${row.value} is a`}
                          value={v.entry?.id ?? ""}
                          onChange={(e) => {
                            setMapPatch((p) => ({ ...p, [row.value]: e.target.value || null }));
                            change();
                          }}
                        >
                          <option value="">Not mapped</option>
                          {domains.map((d) => (
                            <optgroup key={d} label={d}>
                              {profile.entries.filter((e) => e.domain === d).map((e) => (
                                <option key={e.id} value={e.id}>
                                  {e.name}
                                </option>
                              ))}
                            </optgroup>
                          ))}
                        </select>
                        {v.entry && v.match === "auto" && <Tone tone="off">auto</Tone>}
                        {v.entry && v.match === "manual" && <Tone tone="info">mapped</Tone>}
                        {!v.entry &&
                          row.suggestions.map((s) => (
                            <button
                              key={s.id}
                              className="chip chip-out"
                              title="Map to this node type"
                              onClick={() => {
                                setMapPatch((p) => ({ ...p, [row.value]: s.id }));
                                change();
                              }}
                            >
                              {s.name.split(" (")[0]}?
                            </button>
                          ))}
                      </div>
                    </td>
                    <td style={{ textAlign: "center" }}>
                      <Crit value={v.effective} />
                    </td>
                    <td>
                      <div className="row" style={{ gap: 6 }}>
                        <input
                          className="input input-sm num"
                          style={{ width: 62 }}
                          type="number"
                          min={1}
                          max={10}
                          placeholder="–"
                          aria-label={`${row.value} criticality override`}
                          value={v.rule ?? ""}
                          onChange={(e) => {
                            const n = Number(e.target.value);
                            setRulePatch((p) => ({
                              ...p,
                              [row.value]: e.target.value === "" ? null : Math.max(1, Math.min(10, n)),
                            }));
                            change();
                          }}
                        />
                        {v.rule != null && v.catalogCrit != null && (
                          <span className="sub">catalog {v.catalogCrit}</span>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
              {rows.length === 0 && (
                <tr>
                  <td colSpan={5} className="empty">
                    {profile.inventory.length === 0
                      ? "No node types yet — upload an inventory with a node type column."
                      : filter === "todo"
                        ? "Every node type is mapped."
                        : "No node types match."}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <details className="fold">
        <summary>
          How criticality is calculated
          <span className="sub right" style={{ fontWeight: 400 }}>5 factors × weight → 1–10</span>
        </summary>
        <div className="body">
          <div className="grid2" style={{ alignItems: "start" }}>
            <div className="stack" style={{ gap: 8 }}>
              {profile.factors.map((factor) => {
                const total = Object.values(weights).reduce((a, b) => a + b, 0);
                const pct = total > 0 ? ((weights[factor.key] ?? 0) / total) * 100 : 0;
                return (
                  <div key={factor.key} className="row" title={factor.help}>
                    <span style={{ width: 150, fontSize: 13 }}>{factor.label}</span>
                    <input type="range" min={0} max={50} step={5} value={weights[factor.key] ?? 0} aria-label={`${factor.label} weight`}
                      className="grow" onChange={(e) => { setWeights((p) => ({ ...p, [factor.key]: Number(e.target.value) })); change(); }} />
                    <span className="num" style={{ width: 40, textAlign: "right" }}>{Math.round(pct)}%</span>
                  </div>
                );
              })}
              <div className="row" title="Share taken from the single highest factor, so a node extreme on one factor is not averaged down">
                <span style={{ width: 150, fontSize: 13 }}>Highest factor</span>
                <input type="range" min={0} max={100} step={5} value={Math.round(peakShare * 100)} aria-label="Highest-factor share"
                  className="grow" onChange={(e) => { setPeakShare(Number(e.target.value) / 100); change(); }} />
                <span className="num" style={{ width: 40, textAlign: "right" }}>{Math.round(peakShare * 100)}%</span>
              </div>
              <div className="row">
                <span className="sub grow num">1 + 9 × ({Math.round((1 - peakShare) * 100)}% average + {Math.round(peakShare * 100)}% highest)</span>
                <button className="btn btn-ghost btn-sm" onClick={() => {
                  setWeights(Object.fromEntries(profile.factors.map((f) => [f.key, f.default_weight])));
                  setPeakShare(profile.default_peak_share);
                  change();
                }}>Reset</button>
              </div>
            </div>
            <WorkedExample entries={profile.entries} factors={profile.factors} weights={weights} peakShare={peakShare} ratings={ratings} />
          </div>
        </div>
      </details>

      <details className="fold">
        <summary>
          Catalog
          <span className="sub right" style={{ fontWeight: 400 }}>
            {profile.entries.length} node types · re-rate or add your own
          </span>
        </summary>
        <div className="body">
          <input
            className="input input-sm"
            style={{ maxWidth: 260 }}
            placeholder="Search catalog"
            aria-label="Search catalog"
            value={catalogSearch}
            onChange={(e) => setCatalogSearch(e.target.value)}
          />
          <div className="tscroll" style={{ maxHeight: 460, minHeight: 0, border: "1px solid var(--line)", borderRadius: 10 }}>
            <table>
              <thead>
                <tr>
                  <th style={{ textAlign: "left" }}>Node type</th>
                  <th>Crit.</th>
                  {profile.factors.map((f) => (
                    <th key={f.key} title={`${f.label} — ${f.help}`}>
                      {SHORT_FACTOR[f.key] ?? f.label}
                    </th>
                  ))}
                  <th />
                </tr>
              </thead>
              <tbody>
                {catalogRows.map((entry) => {
                  const current = ratings[entry.id] ?? entry.factors;
                  const base = entry.default_factors ?? entry.factors;
                  const edited = factorKeys.some((k) => current[k] !== base[k]);
                  const removed = !entry.builtin && !custom.some((c) => c.id === entry.id);
                  return (
                    <tr key={entry.id} style={{ opacity: removed ? 0.35 : 1 }} title={entry.rationale}>
                      <td style={{ padding: "7px 14px" }}>
                        {entry.name}
                        <div className="sub">{entry.domain}{entry.builtin ? "" : " · custom"}</div>
                      </td>
                      <td style={{ textAlign: "center" }}>
                        <Crit value={critOf(entry)} />
                      </td>
                      {factorKeys.map((key) => (
                        <td key={key} style={{ textAlign: "center" }}>
                          <RatingSelect
                            value={current[key] ?? 3}
                            changed={current[key] !== base[key]}
                            label={`${entry.name} ${key}`}
                            onChange={(value) => {
                              setRatings((p) => ({ ...p, [entry.id]: { ...(p[entry.id] ?? entry.factors), [key]: value } }));
                              change();
                            }}
                          />
                        </td>
                      ))}
                      <td style={{ textAlign: "right", paddingRight: 12 }}>
                        {entry.builtin && edited && (
                          <button
                            className="btn btn-ghost btn-sm"
                            onClick={() => { setRatings((p) => ({ ...p, [entry.id]: { ...entry.default_factors! } })); change(); }}
                          >
                            Reset
                          </button>
                        )}
                        {!entry.builtin && !removed && (
                          <button
                            aria-label={`Delete ${entry.name}`}
                            onClick={() => { setCustom((p) => p.filter((c) => c.id !== entry.id)); change(); }}
                          >
                            <Icon name="trash" size={15} />
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <span className="h2">Add a node type</span>
          <div className="grid2">
            <div className="field">
              <label htmlFor="tc-name">Name</label>
              <input id="tc-name" className="input" value={draft.name} placeholder="Mobile money core" onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
            </div>
            <div className="field">
              <label htmlFor="tc-aliases">Inventory names it matches (comma-separated)</label>
              <input id="tc-aliases" className="input" value={draftAliases} placeholder="mmoney, mfs" onChange={(e) => setDraftAliases(e.target.value)} />
            </div>
          </div>
          <div className="row wrap">
            {profile.factors.map((f) => (
              <label key={f.key} className="row" style={{ gap: 6, fontSize: 12.5 }} title={f.help}>
                {SHORT_FACTOR[f.key] ?? f.label}
                <RatingSelect value={draft.factors[f.key] ?? 3} label={`${f.label} rating`} onChange={(value) => setDraft({ ...draft, factors: { ...draft.factors, [f.key]: value } })} />
              </label>
            ))}
            <Crit value={telecomCriticality(Object.fromEntries(factorKeys.map((k) => [k, draft.factors[k] ?? 3])), weights, peakShare)} />
            <button className="btn btn-sm" disabled={!draft.name.trim()} onClick={addDraft}>
              <Icon name="plus" size={14} /> Add
            </button>
            {custom.filter((c) => !c.id).map((c, i) => (
              <span key={`${c.name}-${i}`} className="chip chip-out">
                {c.name} · unsaved
              </span>
            ))}
          </div>
        </div>
      </details>

      <SaveBar
        dirty={touched}
        saving={save.isPending}
        saved={saved}
        error={save.isError ? "Save failed" : null}
        onSave={() => save.mutate()}
      />
    </>
  );
}


/** Pick any node type and see its five ratings turned into a criticality, step by step. */
function WorkedExample({
  entries, factors, weights, peakShare, ratings,
}: {
  entries: TelecomEntry[];
  factors: { key: string; label: string }[];
  weights: Record<string, number>;
  peakShare: number;
  ratings: Record<string, Record<string, number>>;
}) {
  const [id, setId] = useState(entries.find((e) => e.id === "hss")?.id ?? entries[0]?.id ?? "");
  const entry = entries.find((e) => e.id === id);
  if (!entry) return null;
  const r = ratings[entry.id] ?? entry.factors;
  const total = factors.reduce((a, f) => a + (weights[f.key] ?? 0), 0) || 1;
  const scaled = (k: string) => ((r[k] ?? 3) - 1) / 4;
  const avg = factors.reduce((a, f) => a + (weights[f.key] ?? 0) * scaled(f.key), 0) / total;
  const peak = Math.max(...factors.filter((f) => (weights[f.key] ?? 0) > 0).map((f) => scaled(f.key)));
  const result = Math.min(10, Math.max(1, Math.round(1 + 9 * ((1 - peakShare) * avg + peakShare * peak))));
  return (
    <div className="stack" style={{ gap: 8, padding: 12, borderRadius: 12, background: "var(--panel-2)" }}>
      <div className="row">
        <span className="sub">Example</span>
        <select className="input input-sm grow" aria-label="Example node type" value={id} onChange={(e) => setId(e.target.value)}>
          {entries.map((e) => <option key={e.id} value={e.id}>{e.name}</option>)}
        </select>
        <Crit value={result} />
      </div>
      {factors.map((f) => (
        <div key={f.key} className="row" style={{ gap: 8 }}>
          <span className="sub" style={{ width: 130 }}>{f.label}</span>
          <div className="meter grow"><i style={{ width: `${((r[f.key] ?? 3) / 5) * 100}%`, background: (r[f.key] ?? 3) >= 5 ? "#e5644e" : (r[f.key] ?? 3) >= 4 ? "#dfa13a" : "#60a5fa" }} /></div>
          <span className="num" style={{ width: 28, textAlign: "right" }}>{r[f.key] ?? 3}/5</span>
        </div>
      ))}
      <span className="sub num">average {avg.toFixed(2)} · highest {peak.toFixed(2)} → {(1 + 9 * ((1 - peakShare) * avg + peakShare * peak)).toFixed(1)}</span>
    </div>
  );
}
