import { useCallback, useEffect, useMemo, useState } from "react";

const PREFIX = "vp.layout.";

interface StoredLayout {
  /** Only the columns the reader explicitly moved out of template order. */
  order?: string[];
  /** Only the reader's overrides of the default visibility, never the whole model. */
  visible?: Record<string, boolean>;
}

function read(storageKey: string): StoredLayout {
  try {
    const raw = window.localStorage.getItem(PREFIX + storageKey);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? (parsed as StoredLayout) : {};
  } catch {
    return {};
  }
}

/**
 * Column order + show/hide for one table, persisted per reader.
 *
 * Stores only the reader's *deviations* from the template, for the same reason
 * useColumnVisibility does: the template decides which columns exist, so a field an admin
 * adds later must appear at its natural position and default visibility rather than
 * inheriting "hidden, last" from a snapshot taken before it existed.
 *
 * `allKeys` is the template's own order. A stored order is reconciled against it on every
 * read — keys that no longer exist are dropped, keys that are new are appended — so a
 * template change can never strand a column outside the picker.
 */
export function useTableLayout(
  storageKey: string,
  allKeys: string[],
  defaultVisible: Record<string, boolean>
) {
  const [stored, setStored] = useState<StoredLayout>(() => read(storageKey));

  // Switching tables must not carry the previous table's layout.
  useEffect(() => setStored(read(storageKey)), [storageKey]);

  useEffect(() => {
    try {
      window.localStorage.setItem(PREFIX + storageKey, JSON.stringify(stored));
    } catch {
      /* private mode / quota — the layout just stops persisting */
    }
  }, [storageKey, stored]);

  const orderedKeys = useMemo(() => {
    // A column added since the order was saved goes next to the column it follows in the
    // template, not to the far right where nobody sees it.
    const result = (stored.order ?? []).filter((k) => allKeys.includes(k));
    allKeys.forEach((k, i) => {
      if (result.includes(k)) return;
      const before = allKeys.slice(0, i).reverse().find((p) => result.includes(p));
      result.splice(before ? result.indexOf(before) + 1 : 0, 0, k);
    });
    return result;
  }, [stored.order, allKeys]);

  const visibility = useMemo(
    () => ({ ...defaultVisible, ...(stored.visible ?? {}) }),
    [defaultVisible, stored.visible]
  );

  const toggle = useCallback(
    (key: string) => {
      setStored((prev) => {
        const current = { ...defaultVisible, ...(prev.visible ?? {}) };
        const next = { ...(prev.visible ?? {}), [key]: !current[key] };
        // Drop overrides that match the default again, so the stored blob stays minimal.
        for (const [k, v] of Object.entries(next)) {
          if (defaultVisible[k] === v) delete next[k];
        }
        return { ...prev, visible: next };
      });
    },
    [defaultVisible]
  );

  /** Move a column one slot earlier/later among the columns currently SHOWN — moving it
   *  past a hidden column would look like nothing happened. */
  const move = useCallback(
    (key: string, direction: -1 | 1) => {
      setStored((prev) => {
        const saved = (prev.order ?? []).filter((k) => allKeys.includes(k));
        const full = [...saved, ...allKeys.filter((k) => !saved.includes(k))];
        const current = { ...defaultVisible, ...(prev.visible ?? {}) };
        const shown = full.filter((k) => current[k]);

        const at = shown.indexOf(key);
        const target = at + direction;
        if (at === -1 || target < 0 || target >= shown.length) return prev;

        const from = full.indexOf(key);
        const to = full.indexOf(shown[target]);
        const next = [...full];
        next.splice(from, 1);
        next.splice(to, 0, key);
        return { ...prev, order: next };
      });
    },
    [allKeys, defaultVisible]
  );

  const reset = useCallback(() => setStored({}), []);

  const isCustomized =
    Boolean(stored.order?.length) || Object.keys(stored.visible ?? {}).length > 0;

  return { orderedKeys, visibility, toggle, move, reset, isCustomized };
}
