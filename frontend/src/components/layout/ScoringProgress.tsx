import { useEffect, useRef } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { apiClient } from "../../api/client";

interface Progress {
  status: "idle" | "running" | "complete" | "cancelled" | "interrupted";
  label?: string;
  phase?: string;
  done?: number;
  total?: number;
  started_at?: string;
}

function eta(p: Progress): string | null {
  if (!p.started_at || !p.total || !p.done) return null;
  const elapsed = (Date.now() - new Date(p.started_at).getTime()) / 1000;
  const left = (elapsed / p.done) * (p.total - p.done);
  if (!Number.isFinite(left) || left < 0) return null;
  if (left < 60) return `~${Math.max(5, Math.round(left / 5) * 5)} s left`;
  if (left < 3600) return `~${Math.round(left / 60)} min left`;
  return `~${(left / 3600).toFixed(1)} h left`;
}

/** Header progress bar for background scoring (scan upload, CrowdStrike sync, Rescore all,
 *  startup). Polls fast while a run is going, slowly otherwise; when a run ends the
 *  vulnerability lists are refreshed so the new priorities show up. */
export function ScoringProgress() {
  const queryClient = useQueryClient();
  const { data } = useQuery({
    queryKey: ["scoring-progress"],
    queryFn: async () => (await apiClient.get<Progress>("/api/system/scoring-progress")).data,
    refetchInterval: (q) => (q.state.data?.status === "running" ? 2000 : 15000),
  });
  const wasRunning = useRef(false);
  useEffect(() => {
    const running = data?.status === "running";
    if (wasRunning.current && !running) {
      for (const key of ["unique-vulnerabilities", "vulnerabilities", "scoring-coverage", "dashboard-summary", "cves", "deadlines"]) {
        queryClient.invalidateQueries({ queryKey: [key] });
      }
    }
    wasRunning.current = running;
  }, [data?.status, queryClient]);

  if (!data || data.status !== "running") return null;
  const total = data.total ?? 0;
  const done = data.done ?? 0;
  const pct = total ? Math.round((done / total) * 100) : 0;
  const prewarm = done === 0 && data.phase && data.phase !== "Scoring";
  return (
    <div title={`${data.label ?? "Scoring"} - ${done.toLocaleString()} of ${total.toLocaleString()}`}
      style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0, maxWidth: 460, fontSize: 12.5, color: "var(--fg-2)" }}>
      <span style={{ whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
        {prewarm ? `${data.phase}…` : data.label ?? "Scoring"}
      </span>
      <span style={{ position: "relative", width: 140, height: 6, borderRadius: 3, background: "var(--panel-3)", overflow: "hidden", flex: "none" }}>
        <i style={{ position: "absolute", inset: 0, width: prewarm ? "30%" : `${pct}%`, background: "#8d97a6", borderRadius: 3,
          animation: prewarm ? "scoringSlide 1.4s ease-in-out infinite" : undefined, transition: "width .4s ease" }} />
      </span>
      <span className="num" style={{ whiteSpace: "nowrap" }}>
        {prewarm ? "" : `${done.toLocaleString()} / ${total.toLocaleString()} · ${pct}%`}
        {!prewarm && eta(data) ? ` · ${eta(data)}` : ""}
      </span>
      <style>{"@keyframes scoringSlide{0%{left:-30%}100%{left:100%}}"}</style>
    </div>
  );
}
