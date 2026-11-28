import { useEffect, useRef } from "react";
import type { ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { getReprioritizeStatus, reprioritizeAll } from "../../api/client";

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
