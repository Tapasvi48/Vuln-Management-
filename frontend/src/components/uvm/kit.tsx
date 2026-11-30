import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { getCrowdStrikeStatus, getReprioritizeStatus, reprioritizeAll, startIntelSync } from "../../api/client";
import { Icon } from "./Icon";

/** Small shared pieces for the console-styled settings and workflow screens. */

export const BUCKET_TONE: Record<string, string> = {
  critical: "crit",
  high: "high",
  medium: "med",
  low: "low",
};

export function Tone({ tone, children, title }: { tone: string; children: ReactNode; title?: string }) {
  return (
    <span className={`tone ${tone}`} title={title}>
      {children}
    </span>
  );
}

export function BucketPill({ bucket }: { bucket: string | null | undefined }) {
  if (!bucket) return <Tone tone="off">Unscored</Tone>;
  return <Tone tone={BUCKET_TONE[bucket] ?? "off"}>{bucket[0].toUpperCase() + bucket.slice(1)}</Tone>;
}

export function Toggle({
  checked,
  onChange,
  label,
  disabled,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      className="toggle"
      disabled={disabled}
      onClick={() => onChange(!checked)}
      style={{ border: 0, cursor: disabled ? "not-allowed" : "pointer" }}
    >
      <i />
    </button>
  );
}

/** 1-10 criticality as a coloured number. */
export function Crit({ value }: { value: number }) {
  const tone = value >= 9 ? "crit" : value >= 7 ? "high" : value >= 5 ? "med" : "off";
  return (
    <span className={`tone ${tone} num`} style={{ minWidth: 34, justifyContent: "center" }}>
      {value}
    </span>
  );
}

/**
 * Rescore — re-runs prioritization over every vulnerability with the current settings.
 *
 * One button, used wherever a setting that changes scores is saved. It shows progress while
 * a run is going (whoever started it) and refreshes the lists when the run ends.
 */
export function RescoreButton({ label = "Rescore", primary = false }: { label?: string; primary?: boolean }) {
  const queryClient = useQueryClient();
  const statusQuery = useQuery({
    queryKey: ["reprioritize-status"],
    queryFn: getReprioritizeStatus,
    refetchInterval: (query) => (query.state.data?.status === "running" ? 2000 : false),
  });
  const status = statusQuery.data;
  const running = status?.status === "running";

  const previous = useRef<string | undefined>();
  useEffect(() => {
    if (previous.current === "running" && status && status.status !== "running") {
      queryClient.invalidateQueries();
    }
    previous.current = status?.status;
  }, [status, queryClient]);

  const start = useMutation({
    mutationFn: () => reprioritizeAll(),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["reprioritize-status"] }),
  });

  return (
    <button
      className={`btn ${primary ? "btn-primary" : ""}`}
      disabled={running || start.isPending}
      onClick={() => start.mutate()}
      title="Recalculate every vulnerability's score and priority with the current settings"
    >
      {running
        ? `Rescoring ${status?.done ?? 0}/${status?.total ?? 0}`
        : start.isPending
          ? "Starting…"
          : label}
    </button>
  );
}

/** "Saved. Rescore to apply." with the button beside it — the footer of a settings form. */
export function SaveBar({
  dirty,
  saving,
  saved,
  error,
  onSave,
}: {
  dirty: boolean;
  saving: boolean;
  saved: boolean;
  error?: string | null;
  onSave: () => void;
}) {
  return (
    <div className="panel panel-p row" style={{ position: "sticky", bottom: 12, zIndex: 2 }}>
      <span className="sub grow" style={{ color: error ? "#fca5a5" : undefined }}>
        {error ?? (dirty ? "Unsaved changes" : saved ? "Saved — rescore to apply" : "No changes")}
      </span>
      <RescoreButton />
      <button className="btn btn-primary" disabled={!dirty || saving} onClick={onSave}>
        {saving ? "Saving…" : "Save"}
      </button>
    </div>
  );
}


export const PAGE_SIZES = [50, 100, 250, 500];

/** Table footer pager: "1–50 of 1,234", rows-per-page, first/prev/next/last. `page` is
 *  0-based. Works for client-side slices and server-side offset paging alike. */
export function Pager({ page, pageSize, total, onPage, onPageSize, label }: {
  page: number;
  pageSize: number;
  total: number;
  onPage: (page: number) => void;
  onPageSize: (size: number) => void;
  label?: string;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const current = Math.min(page, pages - 1);
  const from = total === 0 ? 0 : current * pageSize + 1;
  const to = Math.min(total, (current + 1) * pageSize);
  const btn = (aria: string, target: number, flip: boolean, double = false) => (
    <button className="pgbtn" aria-label={aria} title={aria} disabled={target === current || target < 0 || target >= pages}
      onClick={() => onPage(target)} style={{ transform: flip ? "scaleX(-1)" : undefined, opacity: target === current || target < 0 || target >= pages ? 0.35 : 1 }}>
      <Icon name="chevR" size={14} strokeWidth={2} />
      {double && <Icon name="chevR" size={14} strokeWidth={2} style={{ marginLeft: -9 }} />}
    </button>
  );
  return (
    <>
      <span>{from.toLocaleString()}–{to.toLocaleString()} of {total.toLocaleString()}{label ? ` ${label}` : ""}</span>
      <span className="r">
        <label className="sub" style={{ display: "flex", alignItems: "center", gap: 6, marginRight: 10 }}>
          Rows
          <select className="sel" style={{ height: 28, padding: "0 6px", fontSize: 12 }} value={pageSize}
            onChange={(e) => { onPageSize(Number(e.target.value)); onPage(0); }} aria-label="Rows per page">
            {PAGE_SIZES.map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
        </label>
        <span style={{ marginRight: 6 }}>Page {current + 1} of {pages}</span>
        {btn("First page", 0, true, true)}
        {btn("Previous page", current - 1, true)}
        {btn("Next page", current + 1, false)}
        {btn("Last page", pages - 1, false, true)}
      </span>
    </>
  );
}

/** Client-side paging for a table that already holds its rows: returns the current page's
 *  slice and the props for <Pager>. The page resets to 1 whenever `resetKey` changes
 *  (pass the filters), so a filter never leaves you on an empty page. */
export function usePaged<T>(rows: T[], resetKey: unknown, initialSize = 100) {
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(initialSize);
  const key = JSON.stringify(resetKey ?? null);
  useEffect(() => setPage(0), [key]);
  const pages = Math.max(1, Math.ceil(rows.length / pageSize));
  const current = Math.min(page, pages - 1);
  return {
    pageRows: rows.slice(current * pageSize, (current + 1) * pageSize),
    pager: { page: current, pageSize, total: rows.length, onPage: setPage, onPageSize: setPageSize },
  };
}


/** One button for all intel: CrowdStrike for the scan CVEs, then public sources for the ones
 *  CrowdStrike does not rate, then a rescore. Shows the split when the run finishes. */
export function SyncIntelButton({ showResult = false }: { showResult?: boolean }) {
  const queryClient = useQueryClient();
  const status = useQuery({
    queryKey: ["crowdstrike-status"],
    queryFn: getCrowdStrikeStatus,
    refetchInterval: (q) => (q.state.data?.sync?.status === "running" ? 3000 : false),
  });
  const run = useMutation({
    mutationFn: () => startIntelSync(false),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["crowdstrike-status"] });
      queryClient.invalidateQueries({ queryKey: ["scoring-progress"] });
    },
  });
  const sync = status.data?.sync;
  const running = sync?.status === "running" || run.isPending;
  return (
    <span className="row" style={{ gap: 10 }}>
      <button className="btn btn-sm" onClick={() => run.mutate()} disabled={running}
        title="CrowdStrike first, then public sources for CVEs it does not rate, then rescore">
        {running ? "Syncing…" : "Sync intel"}
      </button>
      {showResult && run.data && !running && <span className="sub">{run.data.detail}</span>}
      {showResult && sync?.status === "complete" && sync.to_look_up ? (
        <span className="sub">
          Last sync: {sync.looked_up ?? 0} CVEs checked · CrowdStrike rated {sync.crowdstrike_rated ?? 0} · {sync.sent_to_public ?? 0} to public sources
        </span>
      ) : null}
    </span>
  );
}
