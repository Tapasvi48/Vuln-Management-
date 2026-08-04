import { useMemo, useState } from "react";

/** One dropdown in a table's filter bar, described by how to read its value off a row. */
export interface SelectFilterDef<R> {
  key: string;
  label: string;
  get: (row: R) => string | null | undefined;
  /** Fixed display order; anything not listed sorts alphabetically after it. */
  order?: string[];
}

export interface ActiveFilterChip {
  key: string;
  label: string;
  onClear: () => void;
}

export interface TableFilters<R> {
  search: string;
  setSearch: (value: string) => void;
  selected: Record<string, string>;
  setSelected: (key: string, value: string) => void;
  options: Record<string, string[]>;
  rows: R[];
  activeChips: ActiveFilterChip[];
  clearAll: () => void;
}

/** Client-side search + dropdown filtering for a table.
 *
 * Filtering is deliberately client-side: every view that uses it fetches a capped page
 * (<=500 rows for findings/groups, the LOB's hosts for inventory), so a round trip per
 * keystroke would cost more than it saves. Dropdown options are derived from the rows in
 * hand, so a filter never offers a value that would return nothing. */
export function useTableFilters<R>(
  rows: R[],
  defs: SelectFilterDef<R>[],
  searchText: (row: R) => string
): TableFilters<R> {
  const [search, setSearch] = useState("");
  const [selected, setSelectedState] = useState<Record<string, string>>({});

  const options = useMemo(() => {
    const result: Record<string, string[]> = {};
    for (const def of defs) {
      const values = new Set<string>();
      for (const row of rows) {
        const value = def.get(row);
        if (value != null && value !== "") values.add(String(value));
      }
      const list = [...values];
      const order = def.order;
      list.sort((a, b) => {
        if (order) {
          const ia = order.indexOf(a);
          const ib = order.indexOf(b);
          if (ia !== -1 || ib !== -1) {
            return (ia === -1 ? order.length : ia) - (ib === -1 ? order.length : ib);
          }
        }
        return a.localeCompare(b);
      });
      result[def.key] = list;
    }
    return result;
  }, [rows, defs]);

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return rows.filter((row) => {
      for (const def of defs) {
        const wanted = selected[def.key];
        if (!wanted) continue;
        const value = def.get(row);
        if (String(value ?? "") !== wanted) return false;
      }
      if (!needle) return true;
      return searchText(row).toLowerCase().includes(needle);
    });
  }, [rows, defs, selected, search, searchText]);

  const setSelected = (key: string, value: string) =>
    setSelectedState((prev) => ({ ...prev, [key]: value }));

  const activeChips: ActiveFilterChip[] = defs
    .filter((def) => selected[def.key])
    .map((def) => ({
      key: def.key,
      label: `${def.label}: ${selected[def.key]}`,
      onClear: () => setSelected(def.key, ""),
    }));
  if (search.trim()) {
    activeChips.unshift({
      key: "__search",
      label: `Search: ${search.trim()}`,
      onClear: () => setSearch(""),
    });
  }

  return {
    search,
    setSearch,
    selected,
    setSelected,
    options,
    rows: filtered,
    activeChips,
    clearAll: () => {
      setSearch("");
      setSelectedState({});
    },
  };
}
