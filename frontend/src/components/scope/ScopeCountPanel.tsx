import { useEffect, useState } from "react";
import { Box } from "@mui/material";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { scopeCount } from "../../api/client";
import { ScopeValue } from "./ScopeEditor";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

/** console.css abbreviates two of the pill classes (.s-crit/.s-med); the others match. */
const SEVERITY_PILL_CLASS: Record<string, string> = {
  critical: "s-crit",
  high: "s-high",
  medium: "s-med",
  low: "s-low",
  info: "s-info",
};

/**
 * Live read-out of how many vulnerability groups a scope matches, refreshed as the admin edits
 * the LOB, fields and values — no save required. Shows "matched of total in the LOB" plus the
 * matched groups' distribution by severity.
 */
export function ScopeCountPanel({ scope }: { scope: ScopeValue }) {
  const [debounced, setDebounced] = useState(scope);

  useEffect(() => {
    const timer = setTimeout(() => setDebounced(scope), 300);
    return () => clearTimeout(timer);
  }, [scope]);

  const query = useQuery({
    queryKey: [
      "scope-count",
      debounced.scope_mode,
      debounced.scope_lob_id,
      JSON.stringify(debounced.scope_filters),
    ],
    queryFn: () =>
      scopeCount({
        scope_mode: debounced.scope_mode,
        scope_lob_id: debounced.scope_lob_id,
        scope_filters: debounced.scope_filters,
      }),
    placeholderData: keepPreviousData,
  });

  const result = query.data;
  const filtered = debounced.scope_mode === "filter";
  const severity = [...(result?.severity_breakdown ?? [])].sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.key) - SEVERITY_ORDER.indexOf(b.key) ||
      a.key.localeCompare(b.key)
  );

  return (
    <Box
      sx={{
        border: "1px solid var(--line)",
        borderRadius: "var(--r-md)",
        bgcolor: "var(--panel-2)",
        p: 1.5,
        display: "flex",
        flexDirection: "column",
        gap: 1,
      }}
    >
      {query.isError ? (
        <span className="hint" style={{ margin: 0 }}>
          Couldn't count this scope.
        </span>
      ) : result === undefined ? (
        <span className="hint" style={{ margin: 0 }}>
          Counting…
        </span>
      ) : (
        <>
          <Box sx={{ display: "flex", alignItems: "baseline", gap: 1, flexWrap: "wrap" }}>
            <b style={{ fontSize: 20, lineHeight: 1 }}>
              {result.matched_count.toLocaleString()}
            </b>
            <span className="muted" style={{ fontSize: 13 }}>
              {filtered ? (
                <>
                  matching vulnerability {result.matched_count === 1 ? "group" : "groups"} of{" "}
                  {result.total_count.toLocaleString()} in scope
                </>
              ) : (
                <>vulnerability {result.matched_count === 1 ? "group" : "groups"} in scope</>
              )}
            </span>
            {query.isFetching && (
              <span className="muted" style={{ fontSize: 12 }}>
                · updating…
              </span>
            )}
          </Box>

          {severity.length > 0 ? (
            <Box sx={{ display: "flex", gap: 0.5, flexWrap: "wrap" }}>
              {severity.map((bucket) => (
                <span
                  key={bucket.key}
                  className={`pill ${SEVERITY_PILL_CLASS[bucket.key] ?? "s-info"}`}
                >
                  {bucket.count} {bucket.key}
                </span>
              ))}
            </Box>
          ) : (
            <span className="hint" style={{ margin: 0 }}>
              No vulnerabilities match this scope yet.
            </span>
          )}
        </>
      )}
    </Box>
  );
}
