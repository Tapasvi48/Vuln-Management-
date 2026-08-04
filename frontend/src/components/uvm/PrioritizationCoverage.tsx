import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Icon } from "./Icon";
import {
  getPrioritizationCoverage,
  startAiBackfill,
  type PrioritizationCoverage as Coverage,
} from "../../api/client";

/**
 * How much of the estate is actually AI-scored and ranked — and how to fix the shortfall.
 *
 * The gap this closes: the AI tier fails open. When the model is unreachable every finding
 * still gets a deterministic score and the run reports success, so the estate reads as fully
 * prioritized while containing no AI judgment at all. Nothing in the UI said so; you had to
 * notice that individual rationales ended in "(AI scoring unavailable)".
 *
 * The action is a backfill, not a re-run: it scores only the groups the model never reached,
 * then re-ranks everything (rank is a total ordering — placing ten new groups moves the rest
 * relative to them). It starts even when the model is known to be down, and reports how many
 * actually came back with an AI score versus fell back, because a partial outage still makes
 * progress and "complete" would be a lie.
 */

const SOURCE_LABEL: Record<string, string> = {
  sop: "SOP rule (terminal override)",
  sop_adjusted: "SOP rule adjusted the score",
  public_exploit: "Confirmed exploit evidence",
  ai_reasoning: "AI reasoning",
  heuristic: "Deterministic heuristic only",
  unscored: "Not scored yet",
};

function Stat({
  value,
  total,
  label,
  tone,
}: {
  value: number;
  total: number;
  label: string;
  tone: string;
}) {
  const share = total > 0 ? Math.round((value / total) * 100) : 0;
  return (
    <div className="bigstat">
      <div className="v" style={{ color: tone }}>
        {value.toLocaleString()}
        <span className="muted" style={{ fontSize: 14, fontWeight: 400 }}>
          {" "}
          / {total.toLocaleString()}
        </span>
      </div>
      <div className="k2">{label}</div>
      <div className="meter" style={{ marginTop: 8 }}>
        <i style={{ width: `${share}%`, background: tone }} />
      </div>
    </div>
  );
}

export function PrioritizationCoverage() {
  const queryClient = useQueryClient();

  const query = useQuery({
    queryKey: ["prioritization-coverage"],
    queryFn: () => getPrioritizationCoverage(),
    refetchInterval: (q) =>
      (q.state.data as Coverage | undefined)?.backfill.status === "running" ? 2000 : 30000,
  });
  const data = (query.data ?? null) as Coverage | null;

  const backfill = useMutation({
    mutationFn: startAiBackfill,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["prioritization-coverage"] });
      queryClient.invalidateQueries({ queryKey: ["system-notifications"] });
    },
  });

  if (query.isLoading || !data) {
    return <section className="panel panel-p empty">Loading prioritization coverage…</section>;
  }

  const run = data.backfill;
  const running = run.status === "running";
  const pct = run.total > 0 ? Math.round((run.done / run.total) * 100) : 0;

  return (
    <section className="panel panel-p" aria-label="Prioritization coverage">
      <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
        <span className="cap">Prioritization coverage</span>
        <span className={`tagline ${data.ai_pending === 0 ? "t-ok" : "t-warn"}`}>
          {data.ai_pending === 0
            ? "fully AI-scored"
            : `${data.ai_pending.toLocaleString()} without an AI score`}
        </span>
        <button
          className="btn btn-primary"
          style={{ marginLeft: "auto" }}
          disabled={running || backfill.isPending || data.pending_dedup_keys === 0}
          onClick={() => backfill.mutate()}
          title={
            data.pending_dedup_keys === 0
              ? "Every vulnerability already has an AI risk score."
              : `Scores ${data.pending_dedup_keys} pending vulnerabilities with the model, then re-ranks the whole estate.`
          }
        >
          <Icon name="spark" size={15} strokeWidth={1.8} />
          {running
            ? "Scoring…"
            : data.pending_dedup_keys === 0
              ? "Nothing pending"
              : `AI-score the ${data.pending_dedup_keys} pending and re-rank`}
        </button>
      </div>

      <div className="bigstats" style={{ marginTop: 14 }}>
        <Stat
          value={data.scored}
          total={data.total_groups}
          label="Scored (any tier)"
          tone="#34d399"
        />
        <Stat
          value={data.ai_scored}
          total={data.total_groups}
          label="Scored by the AI model"
          tone={data.ai_scored === 0 ? "#f87171" : "#a78bfa"}
        />
        <Stat
          value={data.ranked}
          total={data.total_groups}
          label="Placed in a remediation order"
          tone="#60a5fa"
        />
      </div>

      {data.blocked_reason && (
        <p className="hint" style={{ marginTop: 12, color: "#fca5a5" }}>
          {data.blocked_reason}
        </p>
      )}

      {/* Where the priorities actually came from — the honest breakdown behind "scored". */}
      <div style={{ marginTop: 16 }}>
        <span className="cap" style={{ display: "block", marginBottom: 8 }}>
          What decided each priority
        </span>
        {data.by_source.map((row) => (
          <div
            className="rrow"
            key={row.source}
            style={{ gridTemplateColumns: "220px 1fr auto" }}
          >
            <span className="muted" style={{ fontSize: 13 }}>
              {SOURCE_LABEL[row.source] ?? row.source}
            </span>
            <span className="bar">
              <i
                style={{
                  width: `${data.total_groups ? (row.count / data.total_groups) * 100 : 0}%`,
                  background: row.source === "heuristic" ? "#f59e0b" : "#5eead4",
                }}
              />
            </span>
            <b style={{ fontSize: 13, whiteSpace: "nowrap" }}>{row.count}</b>
          </div>
        ))}
      </div>

      {/* Live progress, then the outcome — which is not the same as "did it finish". */}
      {running && (
        <div style={{ marginTop: 16 }}>
          <div className="rrow" style={{ gridTemplateColumns: "220px 1fr auto" }}>
            <span className="muted" style={{ fontSize: 13 }}>
              Backfilling
            </span>
            <span className="bar">
              <i style={{ width: `${pct}%`, background: "#a78bfa" }} />
            </span>
            <b style={{ fontSize: 13, whiteSpace: "nowrap" }}>
              {run.done}
              <span className="muted" style={{ fontWeight: 400 }}>/{run.total}</span>
            </b>
          </div>
          <p className="hint" style={{ marginTop: 6 }}>
            {run.ai_scored} scored by the model, {run.fell_back} fell back so far.
          </p>
        </div>
      )}

      {!running && run.status !== "idle" && (
        <p
          className="hint"
          style={{
            marginTop: 14,
            color:
              run.status === "failed"
                ? "#f87171"
                : run.ai_scored === 0 && run.done > 0
                  ? "#facc15"
                  : "#4ade80",
          }}
        >
          {run.status === "failed" ? (
            <>Last backfill failed: {run.error}</>
          ) : run.note ? (
            run.note
          ) : (
            <>
              Last backfill attempted {run.done}: <b>{run.ai_scored} scored by the model</b>,{" "}
              {run.fell_back} fell back to the deterministic heuristic
              {run.rank_source ? `. Re-ranked by the ${run.rank_source} ranker.` : "."}
              {run.ai_scored === 0 && run.done > 0 && (
                <> Fix the model connection and run it again to get real AI judgment.</>
              )}
            </>
          )}
        </p>
      )}

      {backfill.isError && (
        <p className="hint" style={{ marginTop: 10, color: "#f87171" }}>
          {(backfill.error as Error).message}
        </p>
      )}
    </section>
  );
}
