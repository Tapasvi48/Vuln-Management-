import { useEffect, useRef, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  IconButton,
  LinearProgress,
  Link,
  Paper,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from "@mui/material";
import DeleteIcon from "@mui/icons-material/Delete";
import { AxiosError } from "axios";
import { Link as RouterLink } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import {
  SandboxBatch,
  prioritizeBatch,
  deleteBatch,
  getBatchStatus,
  listBatches,
  uploadSandboxCsv,
} from "../api/sandbox";
import { badgeInk } from "../theme/stitch";

const STATUS_COLOR: Record<string, string> = {
  uploaded: "#2f5d8a",
  enriching: "#2f5d8a",
  ready: "#7a5c00",
  prioritizing: "#f59e0b",
  running: "#f59e0b",
  done: "#2f7d5c",
  failed: "#b3261e",
};

/** Statuses where a background phase is in flight (progress bar + polling). */
const IN_FLIGHT = new Set(["enriching", "prioritizing", "running"]);
/** Statuses where the enriched feed data (CVEs/CVSS/EPSS/exploit feeds) is viewable. */
const VIEWABLE = new Set(["ready", "prioritizing", "done"]);

/** Pull the backend's human-readable detail out of an axios error (e.g. the CSV 400s). */
function apiError(err: unknown): string {
  if (err instanceof AxiosError) {
    const detail = (err.response?.data as { detail?: string } | undefined)?.detail;
    if (detail) return detail;
  }
  return (err as Error | undefined)?.message ?? "Request failed";
}

/** Live ETA from actual progress: elapsed / done * remaining. Only meaningful once at least
 *  one row has been scored. Mirrors the RankedResultsPage etaMinutes helper. */
function etaMinutes(startedAt: number | null, done: number, total: number): number | null {
  if (!startedAt || done <= 0 || total <= 0 || done >= total) return null;
  const elapsedMs = Date.now() - startedAt;
  if (elapsedMs <= 0) return null;
  return Math.max(1, Math.round((elapsedMs / done) * (total - done) / 60000));
}

export function SandboxUploadPage() {
  const [dragActive, setDragActive] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [batchName, setBatchName] = useState("");
  const [activeBatchId, setActiveBatchId] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<SandboxBatch | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const queryClient = useQueryClient();

  const batchesQuery = useQuery({
    queryKey: ["sandbox-batches"],
    queryFn: listBatches,
    // Keep the history table fresh while a background assessment runs.
    refetchInterval: 3000,
  });

  // Live progress for the batch being assessed, polled every 2s only while it runs.
  const statusQuery = useQuery({
    queryKey: ["sandbox-status", activeBatchId],
    queryFn: () => getBatchStatus(activeBatchId!),
    enabled: !!activeBatchId,
    refetchInterval: (query) =>
      IN_FLIGHT.has(query.state.data?.status ?? "") ? 2000 : false,
  });

  // While a background phase runs, sample the clock so the ETA can divide elapsed time by rows
  // done. Reset when it settles so the next phase (enrich -> prioritize) recomputes.
  const startTimeRef = useRef<number | null>(null);
  const activeStatus = statusQuery.data?.status;
  useEffect(() => {
    if (IN_FLIGHT.has(activeStatus ?? "") && startTimeRef.current === null) {
      startTimeRef.current = Date.now();
    } else if (!IN_FLIGHT.has(activeStatus ?? "")) {
      startTimeRef.current = null;
    }
  }, [activeStatus]);

  const uploadMutation = useMutation({
    mutationFn: (file: File) => uploadSandboxCsv(file),
    onSuccess: (batch) => {
      setActiveBatchId(batch.id);
      queryClient.invalidateQueries({ queryKey: ["sandbox-batches"] });
    },
  });

  const prioritizeMutation = useMutation({
    mutationFn: (id: string) => prioritizeBatch(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["sandbox-status", activeBatchId] });
      queryClient.invalidateQueries({ queryKey: ["sandbox-batches"] });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => deleteBatch(id),
    onSuccess: () => {
      if (deleteTarget?.id === activeBatchId) setActiveBatchId(null);
      setDeleteTarget(null);
      queryClient.invalidateQueries({ queryKey: ["sandbox-batches"] });
    },
  });

  /** Batch name defaults to the file name; a typed name renames the upload. */
  const fileForUpload = (file: File): File => {
    const trimmed = batchName.trim();
    if (!trimmed || trimmed === file.name) return file;
    return new File([file], trimmed, { type: file.type });
  };

  const handleFiles = (files: FileList | null) => {
    const file = files?.[0];
    if (!file) return;
    setSelectedFile(file);
    setActiveBatchId(null);
  };

  const activeBatch = batchesQuery.data?.find((b) => b.id === activeBatchId);
  const progressPct =
    statusQuery.data && statusQuery.data.total > 0
      ? Math.round((statusQuery.data.done_count / statusQuery.data.total) * 100)
      : 0;
  const doneCount = statusQuery.data?.done_count ?? 0;
  const totalCount = statusQuery.data?.total ?? 0;
  const eta = etaMinutes(startTimeRef.current, doneCount, totalCount);

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Sandbox Assessment"
        description="Paste an ad-hoc list of vulnerabilities (a CSV with vulnerability name and node type columns, no scan file or inventory) and run it through the full prioritization pipeline - CVSS/EPSS/KEV enrichment, deterministic risk and an AI priority bucket. Results are isolated from your real LOB data."
      />

      <Stack spacing={2} sx={{ maxWidth: 640 }}>
        <TextField
          size="small"
          label="Batch name (optional)"
          value={batchName}
          onChange={(e) => setBatchName(e.target.value)}
          helperText="Defaults to the CSV file name. This names the batch in the history below."
        />

        <input
          ref={inputRef}
          type="file"
          accept=".csv,text/csv"
          hidden
          onChange={(e) => handleFiles(e.target.files)}
        />

        <Paper
          variant="outlined"
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragActive(false);
            handleFiles(e.dataTransfer.files);
          }}
          sx={{
            p: 4,
            textAlign: "center",
            borderStyle: "dashed",
            borderColor: dragActive ? "primary.main" : "outline",
            bgcolor: dragActive ? "action.hover" : "transparent",
            transition: "border-color 150ms ease, background-color 150ms ease",
            cursor: "pointer",
          }}
          onClick={() => inputRef.current?.click()}
        >
          <Typography variant="body1" sx={{ fontWeight: 600 }}>
            {selectedFile ? selectedFile.name : "Drop a CSV here, or click to browse"}
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>
            Required column: Vulnerability Name and Node Type. Severity, Risk,
            Closure Action Plan and Timeline are optional and kept verbatim.
          </Typography>
        </Paper>

        <Stack direction="row" spacing={1} alignItems="center">
          <Button
            variant="contained"
            disabled={!selectedFile || uploadMutation.isPending}
            onClick={() => selectedFile && uploadMutation.mutate(fileForUpload(selectedFile))}
          >
            {uploadMutation.isPending ? "Uploading…" : "Upload CSV"}
          </Button>
          {selectedFile && (
            <Button size="small" onClick={() => setSelectedFile(null)}>
              Clear
            </Button>
          )}
          {uploadMutation.isError && (
            <Typography variant="body2" color="error">
              {apiError(uploadMutation.error)}
            </Typography>
          )}
        </Stack>

        {activeBatch && (
          <Paper variant="outlined" sx={{ p: 2 }}>
            <Stack direction="row" spacing={1} alignItems="center" sx={{ mb: 1 }} flexWrap="wrap">
              <Typography variant="body1" sx={{ fontWeight: 600, flexGrow: 1 }}>
                {activeBatch.name}
              </Typography>
              <Chip
                label={activeStatus ?? activeBatch.status}
                size="small"
                sx={{
                  bgcolor: STATUS_COLOR[activeStatus ?? activeBatch.status] ?? "#5c6470",
                  color: badgeInk(STATUS_COLOR[activeStatus ?? activeBatch.status] ?? "#5c6470"),
                }}
              />
            </Stack>

            {IN_FLIGHT.has(activeStatus ?? "") && (
              <Box sx={{ mt: 1 }}>
                <LinearProgress
                  variant="determinate"
                  value={progressPct}
                  sx={{ mb: 1, borderRadius: 1 }}
                />
                <Typography variant="body2" color="text.secondary">
                  {activeStatus === "prioritizing" ? "AI ranking" : "Fetching CVE + feed data"}:{" "}
                  {doneCount} of {totalCount} row(s) ({progressPct}%)
                </Typography>
                {activeStatus === "prioritizing" &&
                  (eta !== null ? (
                    <Typography variant="body2" color="text.secondary">
                      About {eta} min remaining at the current pace - this page refreshes
                      automatically.
                    </Typography>
                  ) : (
                    <Typography variant="body2" color="text.secondary">
                      Scoring in progress - an ETA appears once the first row is done.
                    </Typography>
                  ))}
              </Box>
            )}

            {activeStatus === "ready" && (
              <Alert severity="info" sx={{ mb: 1 }}>
                Feeds fetched for {activeBatch.total} row(s) - CVEs resolved, CVSS/EPSS/KEV and
                exploit-feed data are ready to view. Run AI ranking to add the priority bucket, AI
                exploitability score and remark.
              </Alert>
            )}

            {activeStatus === "done" && (
              <Alert severity="success" sx={{ mb: 1 }}>
                AI ranking complete - {activeBatch.total} row(s) scored.
              </Alert>
            )}

            {activeStatus === "failed" && (
              <Alert severity="error" sx={{ mb: 1 }}>
                Assessment failed:{" "}
                {statusQuery.data?.error_message ?? activeBatch.error_message ?? "unknown error"}
              </Alert>
            )}

            <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
              {VIEWABLE.has(activeStatus ?? "") && (
                <Button
                  variant="outlined"
                  component={RouterLink}
                  to={`/sandbox/${activeBatch.id}`}
                >
                  View results
                </Button>
              )}
              {activeStatus === "ready" && (
                <Button
                  variant="contained"
                  disabled={prioritizeMutation.isPending}
                  onClick={() => activeBatchId && prioritizeMutation.mutate(activeBatchId)}
                >
                  {prioritizeMutation.isPending ? "Starting…" : "Run AI ranking"}
                </Button>
              )}
            </Stack>

            {prioritizeMutation.isError && (
              <Alert severity="error" sx={{ mt: 1 }}>
                Could not start AI ranking: {apiError(prioritizeMutation.error)}
              </Alert>
            )}
          </Paper>
        )}
      </Stack>

      <Paper variant="outlined">
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>Batch</TableCell>
              <TableCell>Status</TableCell>
              <TableCell align="right">Rows</TableCell>
              <TableCell>Created At</TableCell>
              <TableCell>Error</TableCell>
              <TableCell align="right">Results</TableCell>
              <TableCell align="right">Delete</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {(batchesQuery.data?.length ?? 0) === 0 && (
              <TableRow>
                <TableCell colSpan={7} sx={{ py: 5, textAlign: "center" }}>
                  <Typography variant="body2" color="text.secondary">
                    No sandbox batches yet.
                  </Typography>
                </TableCell>
              </TableRow>
            )}
            {(batchesQuery.data ?? []).map((batch) => (
              <TableRow key={batch.id} hover>
                <TableCell>{batch.name}</TableCell>
                <TableCell>
                  <Chip
                    label={batch.status}
                    size="small"
                    sx={{
                      bgcolor: STATUS_COLOR[batch.status] ?? "#5c6470",
                      color: badgeInk(STATUS_COLOR[batch.status] ?? "#5c6470"),
                    }}
                  />
                </TableCell>
                <TableCell align="right" sx={{ fontVariantNumeric: "tabular-nums" }}>
                  {batch.total}
                </TableCell>
                <TableCell>{new Date(batch.created_at).toLocaleString()}</TableCell>
                <TableCell sx={{ color: "error.main" }}>{batch.error_message ?? ""}</TableCell>
                <TableCell align="right">
                  {VIEWABLE.has(batch.status) && (
                    <Link
                      component={RouterLink}
                      to={`/sandbox/${batch.id}`}
                      sx={{ cursor: "pointer" }}
                    >
                      View
                    </Link>
                  )}
                </TableCell>
                <TableCell align="right">
                  <IconButton
                    size="small"
                    aria-label={`Delete batch ${batch.name}`}
                    onClick={() => setDeleteTarget(batch)}
                  >
                    <DeleteIcon fontSize="small" />
                  </IconButton>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Paper>

      <Dialog open={deleteTarget !== null} onClose={() => setDeleteTarget(null)}>
        <DialogTitle>Delete batch?</DialogTitle>
        <DialogContent>
          <DialogContentText>
            This permanently deletes "{deleteTarget?.name}" and all {deleteTarget?.total}{" "}
            assessed row(s). This cannot be undone.
          </DialogContentText>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setDeleteTarget(null)}>Cancel</Button>
          <Button
            color="error"
            variant="contained"
            disabled={deleteMutation.isPending}
            onClick={() => deleteTarget && deleteMutation.mutate(deleteTarget.id)}
          >
            Delete
          </Button>
        </DialogActions>
      </Dialog>
    </Stack>
  );
}


