import { useState } from "react";
import { Box, Checkbox, Menu, MenuItem } from "@mui/material";
import { Icon } from "../uvm/Icon";
import { LineOfBusiness, ScopeField, ScopeFilters } from "../../api/client";

/**
 * Shared editor for the scope a Contact or EmailTemplate covers: either every
 * vulnerability of a LOB (optionally the whole platform), or a field-filtered subset
 * (the same ScopeField list /email-templates/fields returns).
 */

export interface ScopeValue {
  scope_mode: string;
  scope_lob_id: string | null;
  scope_filters: ScopeFilters;
}

/** One-line chip summary of a scope value (used by ContactsPage, EmailTemplatesPage, and the
 *  LOB workspace contacts tab). */
export function scopeSummary(scope: ScopeValue & { lob_name?: string | null }): string {
  if (scope.scope_mode === "filter") {
    const count = Object.keys(scope.scope_filters ?? {}).length;
    return count === 0 ? "Whole platform" : `${count} field filter${count === 1 ? "" : "s"}`;
  }
  return scope.scope_lob_id ? `Whole LOB · ${scope.lob_name ?? ""}` : "Whole platform";
}

interface FilterRow {
  id: number;
  fieldKey: string;
  values: string[];
}

let nextRowId = 0;

/** One entry per field_key, preferring the "group" definition when a field appears both in
 *  the named columns and the template (node_type does). */
function uniqueFields(fields: ScopeField[]): ScopeField[] {
  const seen = new Set<string>();
  const out: ScopeField[] = [];
  for (const field of fields) {
    if (seen.has(field.field_key)) continue;
    seen.add(field.field_key);
    out.push(field);
  }
  return out;
}

function sourceTag(source: string): string {
  if (source === "group") return "group";
  return source === "inventory" ? "inventory" : "scan";
}

export function ScopeEditor({
  value,
  lobs,
  fields,
  onChange,
}: {
  value: ScopeValue;
  lobs: LineOfBusiness[];
  fields: ScopeField[];
  onChange: (v: ScopeValue) => void;
}) {
  const unique = uniqueFields(fields);
  const [rows, setRows] = useState<FilterRow[]>(() =>
    Object.entries(value.scope_filters).map(([fieldKey, values]) => ({
      id: nextRowId++,
      fieldKey,
      values: [...values],
    }))
  );

  const emit = (next: FilterRow[]) => {
    setRows(next);
    const filters: ScopeFilters = {};
    for (const row of next) {
      if (row.fieldKey) filters[row.fieldKey] = row.values;
    }
    onChange({ ...value, scope_filters: filters });
  };

  const setMode = (scope_mode: string) => onChange({ ...value, scope_mode });
  const setLobId = (scope_lob_id: string | null) => onChange({ ...value, scope_lob_id });

  const addRow = () => emit([...rows, { id: nextRowId++, fieldKey: "", values: [] }]);
  const removeRow = (id: number) => emit(rows.filter((row) => row.id !== id));

  const patchRow = (id: number, patch: Partial<FilterRow>) =>
    emit(rows.map((row) => (row.id === id ? { ...row, ...patch } : row)));

  const allLobs = [{ id: "all", name: "All lines of business" }, ...lobs];

  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 1.5 }}>
      <div className="tabs" role="tablist" aria-label="Scope mode">
        <button
          className="tab"
          role="tab"
          aria-selected={value.scope_mode === "lob"}
          onClick={() => setMode("lob")}
        >
          All vulnerabilities of a LOB
        </button>
        <button
          className="tab"
          role="tab"
          aria-selected={value.scope_mode === "filter"}
          onClick={() => setMode("filter")}
        >
          Filter on fields
        </button>
      </div>

      <LobSelect lobs={allLobs} value={value.scope_lob_id} onChange={setLobId} />

      {value.scope_mode === "filter" && (
        <Box sx={{ display: "flex", flexDirection: "column", gap: 1 }}>
          {rows.length === 0 && (
            <p className="hint" style={{ margin: 0 }}>
              No filters yet — this scope matches every group of the selected LOB. Add a
              field below to narrow it.
            </p>
          )}
          {rows.map((row) => (
            <ScopeFilterRow
              key={row.id}
              row={row}
              fields={unique}
              onPatch={(patch) => patchRow(row.id, patch)}
              onRemove={() => removeRow(row.id)}
            />
          ))}
          <Box>
            <button className="btn btn-ghost" onClick={addRow}>
              <Icon name="plus" size={14} strokeWidth={2} /> Add field
            </button>
          </Box>
          <p className="hint" style={{ margin: 0 }}>
            Scan and inventory fields come from the vulnerability template — values are
            whatever the latest uploads actually contain.
          </p>
        </Box>
      )}
    </Box>
  );
}

function LobSelect({
  lobs,
  value,
  onChange,
}: {
  lobs: { id: string; name: string }[];
  value: string | null;
  onChange: (lobId: string | null) => void;
}) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const current = lobs.find((lob) => lob.id === value);
  return (
    <>
      <button className="sel" onClick={(e) => setAnchor(e.currentTarget)}>
        <Icon name="building" size={14} strokeWidth={1.8} />
        {current ? current.name : "All lines of business"}
        <Icon name="chevD" size={14} strokeWidth={1.9} />
      </button>
      <Menu
        open={Boolean(anchor)}
        anchorEl={anchor}
        onClose={() => setAnchor(null)}
        anchorOrigin={{ vertical: "bottom", horizontal: "left" }}
        transformOrigin={{ vertical: "top", horizontal: "left" }}
      >
        {lobs.map((lob) => (
          <MenuItem
            key={lob.id}
            selected={value === lob.id}
            onClick={() => {
              onChange(lob.id === "all" ? null : lob.id);
              setAnchor(null);
            }}
          >
            {lob.name}
          </MenuItem>
        ))}
      </Menu>
    </>
  );
}

function ScopeFilterRow({
  row,
  fields,
  onPatch,
  onRemove,
}: {
  row: FilterRow;
  fields: ScopeField[];
  onPatch: (patch: Partial<FilterRow>) => void;
  onRemove: () => void;
}) {
  const [fieldAnchor, setFieldAnchor] = useState<HTMLElement | null>(null);
  const [valueAnchor, setValueAnchor] = useState<HTMLElement | null>(null);
  const selectedField = fields.find((f) => f.field_key === row.fieldKey);

  const toggleValue = (option: string) => {
    const values = row.values.includes(option)
      ? row.values.filter((v) => v !== option)
      : [...row.values, option];
    onPatch({ values });
  };

  return (
    <Box
      sx={{
        display: "flex",
        alignItems: "center",
        gap: 1,
        flexWrap: "wrap",
        p: 1,
        border: "1px solid var(--line)",
        borderRadius: "var(--r-md)",
        bgcolor: "var(--panel-2)",
      }}
    >
      <button className="sel" onClick={(e) => setFieldAnchor(e.currentTarget)}>
        {selectedField
          ? `${selectedField.label} · ${sourceTag(selectedField.source)}`
          : "Choose a field"}
        <Icon name="chevD" size={14} strokeWidth={1.9} />
      </button>
      <Menu
        open={Boolean(fieldAnchor)}
        anchorEl={fieldAnchor}
        onClose={() => setFieldAnchor(null)}
        anchorOrigin={{ vertical: "bottom", horizontal: "left" }}
        transformOrigin={{ vertical: "top", horizontal: "left" }}
      >
        {fields.map((field) => (
          <MenuItem
            key={field.field_key}
            selected={row.fieldKey === field.field_key}
            onClick={() => {
              onPatch({ fieldKey: field.field_key, values: [] });
              setFieldAnchor(null);
            }}
          >
            {field.label}{" "}
            <span style={{ color: "var(--fg-3)", fontSize: 12 }}>
              · {sourceTag(field.source)}
            </span>
          </MenuItem>
        ))}
      </Menu>

      {selectedField && selectedField.values.length > 0 ? (
        <>
          <button className="sel" onClick={(e) => setValueAnchor(e.currentTarget)}>
            {row.values.length === 0
              ? "Any value"
              : `${row.values.length} selected`}
            <Icon name="chevD" size={14} strokeWidth={1.9} />
          </button>
          <Menu
            open={Boolean(valueAnchor)}
            anchorEl={valueAnchor}
            onClose={() => setValueAnchor(null)}
            anchorOrigin={{ vertical: "bottom", horizontal: "left" }}
            transformOrigin={{ vertical: "top", horizontal: "left" }}
          >
            {selectedField.values.map((option) => (
              <MenuItem
                key={option}
                dense
                onClick={() => toggleValue(option)}
              >
                <Checkbox size="small" checked={row.values.includes(option)} tabIndex={-1} />
                {option}
              </MenuItem>
            ))}
          </Menu>
        </>
      ) : (
        <span className="muted" style={{ fontSize: 12 }}>
          No known values yet
        </span>
      )}

      <button className="iconbtn" aria-label="Remove filter" onClick={onRemove}>
        <Icon name="x" size={14} strokeWidth={2} />
      </button>
    </Box>
  );
}
