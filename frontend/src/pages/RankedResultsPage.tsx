import {
  Alert,
  Box,
  Button,
  Chip,
  LinearProgress,
  Link,
  Stack,
  Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link as RouterLink } from "react-router-dom";
import { PageHeader } from "../components/layout/PageHeader";
import { BatchScoreResult, getRankTestStatus, stopPrioritization } from "../api/client";
import {
  RankedResultsTable,
  ResultCard,
  sortByAiRank,
} from "../components/prioritization/RankedResults";
import { badgeInk } from "../theme/stitch";
import { PRIORITY_BUCKET_COLOR } from "../theme/chartPalette";

const BUCKET_ORDER = ["critical", "high", "medium", "low"];

// Live ETA from actual progress: elapsed / done * remaining. Only meaningful once at
// least one item has been scored.
function etaMinutes(startedAt: string | undefined, done: number, total: number): number | null {
  if (!startedAt || done === 0 || total === 0 || done >= total) return null;
  const elapsedMs = Date.now() - new Date(startedAt).getTime();
  if (elapsedMs <= 0) return null;
  return Math.max(1, Math.round((elapsedMs / done) * (total - done) / 60000));
}

function runDurationMinutes(startedAt?: string, finishedAt?: string): number | null {
  if (!startedAt || !finishedAt) return null;
  const ms = new Date(finishedAt).getTime() - new Date(startedAt).getTime();
  return ms > 0 ? Math.max(1, Math.round(ms / 60000)) : null;
}

function exportCsv(results: BatchScoreResult[]) {
  const header = [
    "rank",
    "vulnerability",
    "bucket",
    "bucket_source",
    "coverage_hosts",
    "node_type",
    "node_criticality",
    "ai_risk_score",
    "epss_score",
    "is_kev",
    "rank_reason",
    "bucket_rationale",
  ];
  const escape = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const lines = [header.join(",")];
  for (const r of results) {
    lines.push(
      [
        r.ai_rank,
        r.vulnerability_name,
        r.priority_bucket,
        r.priority_source,
        r.host_count,
        r.node_type,
        r.criticality_weight,
        r.ai_risk_score,
        r.epss_score,
        r.is_kev,
        r.ai_rank_rationale,
        r.priority_rationale,
      ]
        .map(escape)
        .join(",")
    );
  }
  const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "ranked-vulnerabilities.csv";
  a.click();
  URL.revokeObjectURL(url);
}

export function RankedResultsPage() {
  const queryClient = useQueryClient();

  const { data: status, isLoading } = useQuery({
    queryKey: ["rank-test-status"],
    queryFn: getRankTestStatus,
    // Poll while a run is in flight; a finished result is static until the next run.
    refetchInterval: (query) => (query.state.data?.status === "running" ? 4000 : false),
  });

  const stopMutation = useMutation({
    mutationFn: stopPrioritization,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["rank-test-status"] }),
  });

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Ranked Results"
        description="Outcome of the latest Prioritization Test run: the AI ranks the whole batch into a remediation order in one pass, weighing priority bucket, coverage (how many hosts carry the finding), and the node-type criticality weights from Scoring. Rank 1 = fix first."
      />

      {isLoading && <LinearProgress aria-label="Loading run status" />}

      {status?.status === "idle" && (
        <Alert severity="info">
          No test run yet. Go to{" "}
          <Link component={RouterLink} to="/settings/prioritization-test">
            Prioritization Test
          </Link>
          , select a batch, and run it - results will appear here.
        </Alert>
      )}

      {status?.status === "running" && (() => {
        const eta = etaMinutes(status.started_at, status.done ?? 0, status.total ?? 0);
        return (
          <Box>
            <Typography variant="body1" sx={{ mb: 1 }}>
              {status.phase === "ranking"
                ? "All vulnerabilities scored - AI is now ranking the batch (single pass)…"
                : `Scoring vulnerability ${Math.min((status.done ?? 0) + 1, status.total ?? 0)} of ${status.total ?? "?"}…`}
            </Typography>
            <LinearProgress
              variant={status.phase === "ranking" ? "indeterminate" : "determinate"}
              value={status.total ? ((status.done ?? 0) / status.total) * 100 : 0}
              sx={{ mb: 1 }}
            />
            <Typography variant="caption" color="text.secondary" display="block" sx={{ mb: 1 }}>
              {eta !== null
                ? `About ${eta} min remaining at the current pace - this page refreshes automatically.`
                : "Each vulnerability takes roughly 1–2 minutes of on-prem AI time; this page refreshes automatically."}
            </Typography>
            <Button
              variant="outlined"
              color="warning"
              size="small"
              disabled={stopMutation.isPending}
              onClick={() => stopMutation.mutate()}
            >
              Stop run
            </Button>
          </Box>
        );
      })()}

      {status?.status === "failed" && (
        <Alert severity="error">
          The test run failed: {status.error ?? "unknown error"}
        </Alert>
      )}

      {status?.status === "cancelled" && (
        <Alert severity="warning">
          The test run was stopped after scoring {status.done ?? 0} of {status.total ?? 0}{" "}
          vulnerabilities. Scored buckets were persisted, but no ranking was produced - run a
          new batch to get a ranked order.
        </Alert>
      )}

      {status?.status === "complete" && status.results && (() => {
        const ranked = sortByAiRank(status.results);
        const bucketCounts = BUCKET_ORDER.map((bucket) => ({
          bucket,
          count: ranked.filter((r) => r.priority_bucket === bucket).length,
        })).filter((b) => b.count > 0);
        const duration = runDurationMinutes(status.started_at, status.finished_at);
        return (
          <Stack spacing={2}>
            {status.rank_source === "heuristic" && (
              <Alert severity="warning">
                AI ranking was unavailable (Ollama unreachable) - this order is the
                deterministic fallback: bucket, then coverage x node criticality, then AI
                risk score.
              </Alert>
            )}

            <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
              <Chip label={`${ranked.length} ranked`} size="small" />
              {bucketCounts.map(({ bucket, count }) => (
                <Chip
                  key={bucket}
                  label={`${bucket}: ${count}`}
                  size="small"
                  sx={{ bgcolor: PRIORITY_BUCKET_COLOR[bucket] ?? "#5c6470", color: badgeInk(PRIORITY_BUCKET_COLOR[bucket] ?? "#5c6470") }}
                />
              ))}
              <Chip
                label={status.rank_source === "ai" ? "ranked by AI" : "heuristic order"}
                size="small"
                color={status.rank_source === "ai" ? "success" : "warning"}
                variant="outlined"
              />
              {duration !== null && (
                <Chip label={`took ~${duration} min`} size="small" variant="outlined" />
              )}
              <Box sx={{ flexGrow: 1 }} />
              <Button size="small" variant="outlined" onClick={() => exportCsv(ranked)}>
                Export CSV
              </Button>
            </Stack>

            <RankedResultsTable results={ranked} />

            <Typography variant="h2" component="h2" sx={{ mt: 2 }}>
              Scoring details
            </Typography>
            <Stack spacing={2}>
              {ranked.map((result) => (
                <ResultCard key={result.group_id} result={result} />
              ))}
            </Stack>
          </Stack>
        );
      })()}
    </Stack>
  );
}
