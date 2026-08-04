import { Box, Chip, Grid, Link, Stack, Typography } from "@mui/material";
import { DataGrid, GridColDef } from "@mui/x-data-grid";
import { BatchScoreResult } from "../../api/client";
import { PriorityBadge } from "../ui/Badges";

const PRIORITY_SOURCE_LABEL: Record<string, string> = {
  sop: "SOP rule",
  public_exploit: "public exploit feed",
  ai_reasoning: "AI reasoning (from training knowledge)",
  heuristic: "heuristic fallback (no AI)",
};

export function sourceLabel(source: string): string {
  return PRIORITY_SOURCE_LABEL[source] ?? source.replace(/_/g, " ");
}

// Results arrive ranked by the server's AI batch-ranking step (ai_rank, see
// app/prioritization/ollama_ranker.py); this just puts them in that order for display.
export function sortByAiRank(results: BatchScoreResult[]): BatchScoreResult[] {
  return [...results].sort(
    (a, b) => (a.ai_rank ?? Number.MAX_SAFE_INTEGER) - (b.ai_rank ?? Number.MAX_SAFE_INTEGER)
  );
}

export function RankedResultsTable({ results }: { results: BatchScoreResult[] }) {
  const columns: GridColDef<BatchScoreResult>[] = [
    { field: "ai_rank", headerName: "Rank", width: 70 },
    { field: "vulnerability_name", headerName: "Vulnerability", flex: 1.2, minWidth: 180 },
    {
      field: "priority_bucket",
      headerName: "Bucket",
      width: 110,
      renderCell: (params) => <PriorityBadge value={params.value as string} />,
    },
    { field: "host_count", headerName: "Coverage (hosts)", width: 130, type: "number" },
    {
      field: "criticality_weight",
      headerName: "Node criticality",
      width: 130,
      valueGetter: (value, row) =>
        value != null ? `${row.node_type} (${value})` : `${row.node_type} (–)`,
    },
    { field: "ai_risk_score", headerName: "AI risk", width: 90 },
    { field: "ai_rank_rationale", headerName: "Why this rank", flex: 2, minWidth: 280 },
  ];

  const rows = results.map((r) => ({ ...r, id: r.group_id }));

  return (
    // Grid height follows the row count so short result sets do not leave dead space,
    // capped so a long run still scrolls inside a fixed frame instead of pushing the page.
    <Box sx={{ height: Math.min(38 * (rows.length + 1) + 60, 640), width: "100%" }}>
      <DataGrid
        rows={rows}
        columns={columns}
        hideFooter={rows.length <= 100}
        disableRowSelectionOnClick
        sortingMode="client"
      />
    </Box>
  );
}

export function ResultCard({ result }: { result: BatchScoreResult }) {
  return (
    <Box sx={{ p: 2, border: "1px solid", borderColor: "divider", borderRadius: 1 }}>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" sx={{ mb: 1 }}>
        <Chip label={`#${result.ai_rank ?? "–"}`} size="small" color="primary" />
        <Typography variant="body1" sx={{ fontWeight: 600, flexGrow: 1 }}>
          {result.vulnerability_name}
        </Typography>
        <PriorityBadge value={result.priority_bucket} />
        <Chip label={`source: ${sourceLabel(result.priority_source)}`} size="small" variant="outlined" />
      </Stack>

      <Typography variant="body2" sx={{ mb: 1.5 }}>
        {result.priority_rationale}
      </Typography>

      {result.ai_rank_rationale && (
        <Typography variant="body2" sx={{ mb: 1.5, fontStyle: "italic" }}>
          Rank reasoning: {result.ai_rank_rationale}
        </Typography>
      )}

      <Grid container spacing={2} sx={{ mb: 1.5 }}>
        <Grid item xs={6} sm={3}>
          <Typography variant="caption" color="text.secondary" display="block">
            Coverage (blast radius)
          </Typography>
          <Typography variant="body2">{result.host_count} host(s)</Typography>
        </Grid>
        <Grid item xs={6} sm={3}>
          <Typography variant="caption" color="text.secondary" display="block">
            Node type criticality
          </Typography>
          <Typography variant="body2">
            {result.node_type} ({result.criticality_weight ?? "unweighted"})
          </Typography>
        </Grid>
        <Grid item xs={6} sm={3}>
          <Typography variant="caption" color="text.secondary" display="block">
            AI risk score
          </Typography>
          <Typography variant="body2">{result.ai_risk_score ?? "n/a"}</Typography>
        </Grid>
        <Grid item xs={6} sm={3}>
          <Typography variant="caption" color="text.secondary" display="block">
            EPSS / KEV
          </Typography>
          <Typography variant="body2">
            {result.epss_score ?? "n/a"} / {result.is_kev ? "yes" : "no"}
          </Typography>
        </Grid>
      </Grid>

      {result.exploit_sources.length > 0 && (
        <Stack direction="row" spacing={0.5} flexWrap="wrap" sx={{ mb: 1 }}>
          {result.exploit_sources.map((s) => (
            <Chip key={s} label={`exploit: ${s.replace(/_/g, " ")}`} size="small" color="warning" variant="outlined" />
          ))}
        </Stack>
      )}

      {Object.keys(result.exploit_links).length > 0 && (
        <Stack spacing={0.25}>
          {Object.entries(result.exploit_links).map(([source, urls]) =>
            urls.slice(0, 2).map((url) => (
              <Typography key={url} variant="caption">
                <Link href={url} target="_blank" rel="noopener noreferrer">
                  {source.replace(/_/g, " ")}: {url}
                </Link>
              </Typography>
            ))
          )}
        </Stack>
      )}
    </Box>
  );
}
