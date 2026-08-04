import { useState } from "react";
import { Alert, Box, Button, Chip, Link, Stack, TextField, Typography } from "@mui/material";
import { DataGrid, GridColDef } from "@mui/x-data-grid";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link as RouterLink, useNavigate } from "react-router-dom";
import { PageHeader } from "../components/layout/PageHeader";
import {
  UniqueVulnerability,
  getRankTestStatus,
  listUniqueVulnerabilities,
  startRankTestRun,
} from "../api/client";
import { badgeInk } from "../theme/stitch";
import { severityColor } from "../theme/theme";
import { PRIORITY_BUCKET_COLOR } from "../theme/chartPalette";

export function PrioritizationTestPage() {
  const [search, setSearch] = useState("");
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["prioritization-test-groups", search],
    queryFn: () => listUniqueVulnerabilities({ search: search || undefined }, 500, 0),
  });

  // Only one test run can execute at a time - surface an in-flight run here so the
  // button doesn't just fail with a 409.
  const statusQuery = useQuery({
    queryKey: ["rank-test-status"],
    queryFn: getRankTestStatus,
    refetchInterval: (query) => (query.state.data?.status === "running" ? 5000 : false),
  });
  const runInProgress = statusQuery.data?.status === "running";

  const runMutation = useMutation({
    mutationFn: () => startRankTestRun(selectedIds),
    // The run continues server-side; the Ranked Results page polls its progress.
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["rank-test-status"] });
      navigate("/settings/prioritization-test/results");
    },
  });

  // At ~1.5 min of on-prem AI time per vulnerability plus one ranking pass at the end.
  const estimatedMinutes = Math.max(2, Math.round(selectedIds.length * 1.5 + 2));

  const columns: GridColDef<UniqueVulnerability>[] = [
    { field: "vulnerability_name", headerName: "Vulnerability", flex: 2, minWidth: 220 },
    {
      field: "max_severity",
      headerName: "Severity",
      width: 110,
      renderCell: (params) => (
        <Chip
          label={params.value}
          size="small"
          sx={{ bgcolor: severityColor[params.value as string] ?? "#5c6470", color: badgeInk(severityColor[params.value as string] ?? "#5c6470") }}
        />
      ),
    },
    { field: "node_type", headerName: "Node Type", width: 130 },
    { field: "host_count", headerName: "Hosts", width: 90, type: "number" },
    {
      field: "priority_bucket",
      headerName: "Current bucket",
      width: 130,
      renderCell: (params) =>
        params.value ? (
          <Chip
            label={params.value}
            size="small"
            sx={{ bgcolor: PRIORITY_BUCKET_COLOR[params.value as string] ?? "#5c6470", color: badgeInk(PRIORITY_BUCKET_COLOR[params.value as string] ?? "#5c6470") }}
          />
        ) : (
          "unscored"
        ),
    },
  ];

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Prioritization Test"
        description={
          'Pick a batch of vulnerabilities (any size - 10 for a quick check, 50-100 for a ' +
          "fuller POC run) and run them through the real scoring pipeline: SOP rules, public " +
          "exploit feeds, then AI reasoning. The scored batch is then AI-ranked into a " +
          "remediation order using coverage (host count) and node-type criticality. The run " +
          "executes in the background - expect roughly 1-2 minutes per vulnerability - and " +
          "you'll be taken to the Ranked Results page to watch progress and see the final " +
          'order. Buckets are persisted, same as "Reprioritize selected" on the ' +
          "Vulnerabilities page."
        }
      />

      <TextField
        label="Search vulnerability name"
        value={search}
        onChange={(e) => setSearch(e.target.value)}
        sx={{ minWidth: 320, maxWidth: 420 }}
      />

      {isError && (
        <Alert severity="error">
          Failed to load vulnerabilities: {(error as Error).message}
        </Alert>
      )}

      {runInProgress && (
        <Alert severity="info">
          A test run is already in progress ({statusQuery.data?.done ?? 0}/
          {statusQuery.data?.total ?? "?"} scored) — watch it on the{" "}
          <Link component={RouterLink} to="/settings/prioritization-test/results">
            Ranked Results
          </Link>{" "}
          page. A new batch can be started once it finishes.
        </Alert>
      )}

      <Box sx={{ height: 520, width: "100%" }}>
        <DataGrid
          rows={data?.items ?? []}
          columns={columns}
          loading={isLoading}
          checkboxSelection
          rowSelectionModel={selectedIds}
          onRowSelectionModelChange={(model) => setSelectedIds(model as string[])}
          initialState={{ pagination: { paginationModel: { pageSize: 25 } } }}
          pageSizeOptions={[10, 25, 50, 100]}
        />
      </Box>

      <Box>
        <Button
          variant="contained"
          disabled={selectedIds.length === 0 || runMutation.isPending || runInProgress}
          onClick={() => runMutation.mutate()}
        >
          {runMutation.isPending
            ? "Starting…"
            : `Run test batch (${selectedIds.length} selected)`}
        </Button>
        {selectedIds.length > 0 && !runInProgress && (
          <Typography variant="caption" color="text.secondary" display="block" sx={{ mt: 1 }}>
            Estimated time: ~{estimatedMinutes} min for {selectedIds.length} vulnerabilit
            {selectedIds.length === 1 ? "y" : "ies"} on the on-prem model.
          </Typography>
        )}
      </Box>

      {runMutation.isError && (
        <Alert severity="error">{(runMutation.error as Error).message}</Alert>
      )}
    </Stack>
  );
}
