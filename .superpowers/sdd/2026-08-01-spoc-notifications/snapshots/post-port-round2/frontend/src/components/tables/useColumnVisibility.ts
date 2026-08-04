import { useCallback, useEffect, useMemo, useState } from "react";
import type { GridColumnVisibilityModel } from "@mui/x-data-grid";

const PREFIX = "vp.columns.";

function read(storageKey: string): GridColumnVisibilityModel {
  try {
    const raw = window.localStorage.getItem(PREFIX + storageKey);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? (parsed as GridColumnVisibilityModel) : {};
  } catch {
    return {};
  }
}

/** Column show/hide state for one table, persisted per user in localStorage.
 *
 * Only the user's *overrides* are stored, never the whole model. The template drives which
 * columns exist, so a field added in Template Settings must appear at its default visibility
 * rather than inheriting a stale "hidden" from a model snapshot taken before it existed. */
export function useColumnVisibility(storageKey: string, defaults: GridColumnVisibilityModel) {
  const [overrides, setOverrides] = useState<GridColumnVisibilityModel>(() => read(storageKey));

  // Switching tables (a different storageKey) must not carry the previous table's overrides.
  useEffect(() => setOverrides(read(storageKey)), [storageKey]);

  useEffect(() => {
    try {
      window.localStorage.setItem(PREFIX + storageKey, JSON.stringify(overrides));
    } catch {
      /* private mode / quota - visibility just stops persisting */
    }
  }, [storageKey, overrides]);

  const model = useMemo(() => ({ ...defaults, ...overrides }), [defaults, overrides]);

  const setModel = useCallback(
    (next: GridColumnVisibilityModel) => {
      const diff: GridColumnVisibilityModel = {};
      for (const [field, visible] of Object.entries(next)) {
        if (defaults[field] !== visible) diff[field] = visible;
      }
      setOverrides(diff);
    },
    [defaults]
  );

  const reset = useCallback(() => setOverrides({}), []);

  return { model, setModel, reset, isCustomized: Object.keys(overrides).length > 0 };
}
