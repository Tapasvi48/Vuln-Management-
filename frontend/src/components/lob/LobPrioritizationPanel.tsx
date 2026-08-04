import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, Box, Button, LinearProgress, Stack, Typography } from "@mui/material";
import AutoAwesomeIcon from "@mui/icons-material/AutoAwesome";
import CheckCircleOutlineIcon from "@mui/icons-material/CheckCircleOutline";
import ErrorOutlineIcon from "@mui/icons-material/ErrorOutline";
import {
  getPrioritizationCoverage,
  getReprioritizeStatus,
  reprioritizeAll,
  type PrioritizationCoverage,
  type ReprioritizeStatus,
} from "../../api/client";

/**
 * Run prioritization for one LOB, and actually see it happen.
 *
 * The problem this fixes: the run control was a header button that flipped to "Prioritizing
 * 5/15…" and back, with no home for a progress bar, a completion state, or - the important
 * one - an error. A background job you cannot watch is a background job you cannot trust, and
 * the AI tier fails *open* (a run "completes" having scored nothing because the model was
 * down), so "it finished" is not the same as "it worked". This panel says both.
 *
 * The run status is a single global slot (one worker pool, one run at a time), so a run
 * started from another LOB shows here too - correct, because it is the same pool. The AI
 * coverage numbers are scoped to THIS LOB.
 */

export function LobPrioritizationPanel({ lobName }: { lobName: string }) {
  const queryClient = useQueryClient();
  const [justFinished, setJustFinished] = useState(false);

  const statusQuery = useQuery({
    queryKey: ["reprioritize-status"],
    queryFn: getReprioritizeStatus,
    refetchInterval: (q) =>
      (q.state.data as ReprioritizeStatus | undefined)?.status === "running" ? 1500 : 0,
  });
  const status = (statusQuery.data ?? null) as ReprioritizeStatus | null;
  const running = status?.status === "running";

  const coverageQuery = useQuery({
    queryKey: ["prioritization-coverage", lobName],
    queryFn: () => getPrioritizationCoverage(lobName),
    enabled: !!lobName,
    refetchInterval: running ? 2000 : 0,
  });
  const coverage = (coverageQuery.data ?? null) as PrioritizationCoverage | null;

  // When a run flips from running -> finished, refresh the coverage and everything the run
  // touched (the vulnerability list, the dashboard), and hold a one-shot "just finished"
  // banner so the outcome is visible even if the user was not staring at the bar.
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !running) {
      setJustFinished(true);
      queryClient.invalidateQueries({ queryKey: ["prioritization-coverage"] });
      queryClient.invalidateQueries({ queryKey: ["vulnerabilities"] });
      queryClient.invalidateQueries({ queryKey: ["dashboard-metrics"] });
    }
    wasRunning.current = running;
  }, [running, queryClient]);

  const start = useMutation({
    mutationFn: () => reprioritizeAll(lobName || undefined),
    onSuccess: () => {
      setJustFinished(false);
      queryClient.invalidateQueries({ queryKey: ["reprioritize-status"] });
    },
  });

  const pct =
    status && status.total > 0 ? Math.round((status.done / status.total) * 100) : 0;
  const runningThisLob = running && status?.lob === lobName;
  const runningElsewhere = running && status?.lob !== lobName;

  const aiScored = coverage?.ai_scored ?? 0;
  const aiTotal = coverage?.total_groups ?? 0;
  const ranked = coverage?.ranked ?? 0;

  return (
    <Box
      className="panel"
      sx={{ p: 2.5, mb: 2 }}
      aria-label={`Prioritization for ${lobName}`}
    >
      <Stack direction="row" alignItems="center" spacing={1.5} flexWrap="wrap" useFlexGap>
        <span className="cap">Prioritization</span>
        {running ? (
          <span className="tagline t-info">
            {status?.lob ? `${status.lob}: ` : ""}
            {status?.done}/{status?.total}
          </span>
        ) : status?.status === "failed" ? (
          <span className="tagline t-warn">last run failed</span>
        ) : status?.status === "complete" ? (
          <span className="tagline t-ok">idle</span>
        ) : (
          <span className="tagline t-off">idle</span>
        )}

        <Button
          variant="contained"
          size="small"
          startIcon={<AutoAwesomeIcon sx={{ fontSize: 15 }} />}
          disabled={running || start.isPending}
          onClick={() => start.mutate()}
          sx={{ ml: "auto" }}
        >
          {runningThisLob
            ? "Prioritizing…"
            : runningElsewhere
              ? "Another run in progress"
              : start.isPending
                ? "Starting…"
                : "Prioritize this LOB"}
        </Button>
      </Stack>

      {/* Live progress. */}
      {running && (
        <Box sx={{ mt: 2 }}>
          <LinearProgress
            variant="determinate"
            value={pct}
            sx={{ height: 8, borderRadius: 1 }}
          />
          <Typography variant="caption" color="text.secondary" sx={{ mt: 0.75, display: "block" }}>
            Scoring {status?.done} of {status?.total} vulnerabilities
            {runningElsewhere ? " (started from another LOB — same worker pool)" : ""}. One
            model call per vulnerability, so this is slow on a local model.
          </Typography>
        </Box>
      )}

      {/* Error from the last run. */}
      {!running && status?.status === "failed" && status.error && (
        <Alert severity="error" icon={<ErrorOutlineIcon />} sx={{ mt: 1.5 }}>
          {status.error}
        </Alert>
      )}

      {/* One-shot completion outcome. */}
      {!running && justFinished && status?.status !== "failed" && (
        <Alert
          severity={aiScored === 0 ? "warning" : "success"}
          icon={aiScored === 0 ? <ErrorOutlineIcon /> : <CheckCircleOutlineIcon />}
          sx={{ mt: 1.5 }}
          onClose={() => setJustFinished(false)}
        >
          {aiScored === 0
            ? "Run finished, but nothing was AI-scored — the deterministic score stood in for the model. Check the reason below."
            : `Run finished. ${aiScored} of ${aiTotal} vulnerabilities carry an AI score.`}
        </Alert>
      )}

      {/* Why the AI tier isn't contributing, if it isn't. Estate-wide fact, shown here too. */}
      {coverage?.blocked_reason && (
        <Alert severity="warning" sx={{ mt: 1.5 }}>
          {coverage.blocked_reason}
        </Alert>
      )}

      {/* This LOB's coverage, always visible. */}
      {coverage && (
        <Stack direction="row" spacing={3} sx={{ mt: 2 }} flexWrap="wrap" useFlexGap>
          <Coverage label="Scored" value={coverage.scored} total={aiTotal} tone="#34d399" />
          <Coverage
            label="AI-scored"
            value={aiScored}
            total={aiTotal}
            tone={aiScored === 0 ? "#f87171" : "#a78bfa"}
          />
          <Coverage label="Ranked" value={ranked} total={aiTotal} tone="#60a5fa" />
        </Stack>
      )}
    </Box>
  );
}

function Coverage({
  label,
  value,
  total,
  tone,
}: {
  label: string;
  value: number;
  total: number;
  tone: string;
}) {
  const pct = total > 0 ? Math.round((value / total) * 100) : 0;
  return (
    <Box sx={{ minWidth: 130, flex: "1 1 130px" }}>
      <Stack direction="row" alignItems="baseline" spacing={0.75}>
        <Typography sx={{ fontSize: 18, fontWeight: 600, color: tone, fontVariantNumeric: "tabular-nums" }}>
          {value.toLocaleString()}
        </Typography>
        <Typography variant="caption" color="text.secondary">
          / {total.toLocaleString()}
        </Typography>
      </Stack>
      <Typography variant="caption" color="text.secondary">
        {label}
      </Typography>
      <Box className="meter" sx={{ mt: 0.5 }}>
        <i style={{ width: `${pct}%`, background: tone }} />
      </Box>
    </Box>
  );
}
