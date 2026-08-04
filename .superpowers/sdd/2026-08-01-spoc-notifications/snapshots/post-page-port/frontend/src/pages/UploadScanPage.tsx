import { useRef, useState } from "react";
import {
  Alert,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  FormControl,
  IconButton,
  InputLabel,
  MenuItem,
  Paper,
  Select,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Typography,
} from "@mui/material";
import DeleteIcon from "@mui/icons-material/Delete";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import { deleteScan, listLobs, listScans, uploadScan } from "../api/client";
import { badgeInk } from "../theme/stitch";

const STATUS_COLOR: Record<string, string> = {
  pending: "#5c6470",
  parsing: "#2f5d8a",
  normalizing: "#2f5d8a",
  complete: "#2f7d5c",
  failed: "#b3261e",
};

export function UploadScanPage() {
  const [dragActive, setDragActive] = useState(false);
  const [lobId, setLobId] = useState<string>("");
  const [deleteTarget, setDeleteTarget] = useState<{ id: string; filename: string } | null>(
    null
  );
  const inputRef = useRef<HTMLInputElement>(null);
  const queryClient = useQueryClient();

  const lobsQuery = useQuery({ queryKey: ["lobs"], queryFn: () => listLobs() });

  const scansQuery = useQuery({
    queryKey: ["scans"],
    queryFn: () => listScans(),
    refetchInterval: 3000,
  });

  const uploadMutation = useMutation({
    mutationFn: (file: File) => uploadScan(file, lobId),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["scans"] }),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => deleteScan(id),
    onSuccess: () => {
      setDeleteTarget(null);
      queryClient.invalidateQueries({ queryKey: ["scans"] });
      queryClient.invalidateQueries({ queryKey: ["vulnerabilities"] });
      queryClient.invalidateQueries({ queryKey: ["dashboard-summary"] });
    },
  });

  const lobName = (id: string | null) =>
    lobsQuery.data?.find((l) => l.id === id)?.name ?? "—";

  const handleFiles = (files: FileList | null) => {
    const file = files?.[0];
    if (file && lobId) uploadMutation.mutate(file);
  };

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Upload Scan"
        description="Ingest a Tenable scan export into a Line of Business. Ingestion runs in the background; progress shows in the import history below."
      />

      <FormControl size="small" sx={{ minWidth: 260 }}>
        <InputLabel id="upload-lob-label">Line of Business</InputLabel>
        <Select
          labelId="upload-lob-label"
          label="Line of Business"
          value={lobId}
          onChange={(e) => setLobId(e.target.value)}
        >
          {(lobsQuery.data ?? []).map((lob) => (
            <MenuItem key={lob.id} value={lob.id}>
              {lob.name}
            </MenuItem>
          ))}
        </Select>
      </FormControl>

      {!lobId && (
        <Alert severity="info">
          Select a Line of Business before uploading — every scan is segregated by LOB.
        </Alert>
      )}

      <Paper
        variant="outlined"
        onDragOver={(e) => {
          e.preventDefault();
          if (lobId) setDragActive(true);
        }}
        onDragLeave={() => setDragActive(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragActive(false);
          handleFiles(e.dataTransfer.files);
        }}
        sx={{
          p: 6,
          textAlign: "center",
          borderStyle: "dashed",
          borderColor: dragActive ? "primary.main" : "divider",
          bgcolor: dragActive ? "action.hover" : "background.paper",
          cursor: lobId ? "pointer" : "not-allowed",
          opacity: lobId ? 1 : 0.6,
        }}
        onClick={() => lobId && inputRef.current?.click()}
      >
        <input
          ref={inputRef}
          type="file"
          accept=".nessus,.csv"
          hidden
          aria-label="Scan file"
          onChange={(e) => handleFiles(e.target.files)}
        />
        <Typography variant="h3" component="p" sx={{ mb: 1 }}>
          Drop a .nessus or .csv file here, or click to browse
        </Typography>
        <Typography variant="body2" color="text.secondary">
          Tenable .nessus (XML) exports and Nessus CSV scan exports are both supported.
        </Typography>
      </Paper>

      {uploadMutation.isPending && <Alert severity="info">Uploading…</Alert>}
      {uploadMutation.isError && (
        <Alert severity="error">{(uploadMutation.error as Error).message}</Alert>
      )}
      {uploadMutation.isSuccess && (
        <Alert severity="success">Uploaded — ingestion running in the background.</Alert>
      )}

      <Typography variant="h2" component="h2">
        Import History {scansQuery.data ? `(${scansQuery.data.length})` : ""}
      </Typography>
      <Paper variant="outlined" sx={{ mt: -1 }}>
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>Filename</TableCell>
              <TableCell>LOB</TableCell>
              <TableCell>Status</TableCell>
              <TableCell align="right">Findings</TableCell>
              <TableCell>Uploaded At</TableCell>
              <TableCell>Error</TableCell>
              <TableCell align="right">Delete</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {(scansQuery.data?.length ?? 0) === 0 && (
              <TableRow>
                <TableCell colSpan={7} sx={{ py: 5, textAlign: "center" }}>
                  <Typography variant="body2" color="text.secondary">
                    No scans imported yet.
                  </Typography>
                </TableCell>
              </TableRow>
            )}
            {(scansQuery.data ?? []).map((scan) => (
              <TableRow key={scan.id} hover>
                <TableCell>{scan.filename}</TableCell>
                <TableCell>{lobName(scan.lob_id)}</TableCell>
                <TableCell>
                  <Chip
                    label={scan.status}
                    size="small"
                    sx={{
                      bgcolor: STATUS_COLOR[scan.status] ?? "#5c6470",
                      color: badgeInk(STATUS_COLOR[scan.status] ?? "#5c6470"),
                    }}
                  />
                  {scan.status === "prioritizing" && scan.groups_total ? (
                    <Typography variant="caption" sx={{ ml: 1 }} color="text.secondary">
                      {scan.groups_prioritized ?? 0}/{scan.groups_total}
                    </Typography>
                  ) : null}
                </TableCell>
                <TableCell align="right" sx={{ fontVariantNumeric: "tabular-nums" }}>
                  {scan.finding_count}
                </TableCell>
                <TableCell>{new Date(scan.uploaded_at).toLocaleString()}</TableCell>
                <TableCell sx={{ color: "error.main" }}>{scan.error_message ?? ""}</TableCell>
                <TableCell align="right">
                  <IconButton
                    size="small"
                    aria-label={`Delete scan ${scan.filename}`}
                    onClick={() => setDeleteTarget({ id: scan.id, filename: scan.filename })}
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
        <DialogTitle>Delete scan?</DialogTitle>
        <DialogContent>
          <DialogContentText>
            This permanently deletes "{deleteTarget?.filename}" and all findings derived from
            it, then rebuilds its Line of Business's vulnerability groups. This cannot be
            undone.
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
