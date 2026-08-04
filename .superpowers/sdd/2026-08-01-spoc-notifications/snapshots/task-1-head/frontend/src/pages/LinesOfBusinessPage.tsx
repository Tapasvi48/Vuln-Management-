import { useState } from "react";
import {
  Alert,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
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
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link as RouterLink, useNavigate } from "react-router-dom";
import { PageHeader } from "../components/layout/PageHeader";
import {
  LineOfBusiness,
  createLob,
  deleteLob,
  listLobs,
  updateLob,
} from "../api/client";

function DeleteLobDialog({
  lob,
  onClose,
}: {
  lob: LineOfBusiness | null;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const [confirmText, setConfirmText] = useState("");

  const deleteMutation = useMutation({
    mutationFn: () => deleteLob(lob!.id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["lobs"] });
      onClose();
    },
  });

  const handleClose = () => {
    setConfirmText("");
    deleteMutation.reset();
    onClose();
  };

  return (
    <Dialog open={lob !== null} onClose={handleClose} maxWidth="sm" fullWidth>
      <DialogTitle>Delete "{lob?.name}"?</DialogTitle>
      <DialogContent>
        <DialogContentText sx={{ mb: 2 }}>
          This permanently deletes every scan, finding, inventory import, and vulnerability
          group under this LOB. This cannot be undone. Type the LOB name to confirm.
        </DialogContentText>
        <TextField
          fullWidth
          size="small"
          label="LOB name"
          value={confirmText}
          onChange={(e) => setConfirmText(e.target.value)}
          autoFocus
        />
        {deleteMutation.isError && (
          <Alert severity="error" sx={{ mt: 2 }}>
            {(deleteMutation.error as Error).message}
          </Alert>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={handleClose}>Cancel</Button>
        <Button
          color="error"
          variant="contained"
          disabled={confirmText !== lob?.name || deleteMutation.isPending}
          onClick={() => deleteMutation.mutate()}
        >
          Delete permanently
        </Button>
      </DialogActions>
    </Dialog>
  );
}

export function LinesOfBusinessPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [dialogOpen, setDialogOpen] = useState(false);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [deleteTarget, setDeleteTarget] = useState<LineOfBusiness | null>(null);

  const lobsQuery = useQuery({
    queryKey: ["lobs", "all"],
    queryFn: () => listLobs(true),
  });

  const createMutation = useMutation({
    mutationFn: () => createLob({ name, description: description || null }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["lobs"] });
      setDialogOpen(false);
      setName("");
      setDescription("");
    },
  });

  const toggleActiveMutation = useMutation({
    mutationFn: (lob: LineOfBusiness) =>
      updateLob(lob.id, { is_active: !lob.is_active }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["lobs"] }),
  });

  const lobs = lobsQuery.data ?? [];

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Lines of Business"
        description="Each LOB is an isolated workspace — upload its scans and inventory, and view its vulnerabilities separately. Open a LOB to get started."
        actions={
          <Button variant="contained" onClick={() => setDialogOpen(true)}>
            Add LOB
          </Button>
        }
      />

      {createMutation.isError && (
        <Alert severity="error">{(createMutation.error as Error).message}</Alert>
      )}

      <Paper variant="outlined">
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>Name</TableCell>
              <TableCell>Description</TableCell>
              <TableCell>Status</TableCell>
              <TableCell align="right">Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {!lobsQuery.isLoading && lobs.length === 0 && (
              <TableRow>
                <TableCell colSpan={4} sx={{ py: 5, textAlign: "center" }}>
                  <Typography variant="body2" color="text.secondary">
                    No lines of business yet — use “Add LOB” to create the first one.
                  </Typography>
                </TableCell>
              </TableRow>
            )}
            {lobs.map((lob) => (
              <TableRow key={lob.id} hover>
                <TableCell>
                  <Link
                    component={RouterLink}
                    to={`/lobs/${lob.id}`}
                    underline="hover"
                    sx={{ fontWeight: 600 }}
                  >
                    {lob.name}
                  </Link>
                </TableCell>
                <TableCell>{lob.description ?? ""}</TableCell>
                <TableCell>
                  <Chip
                    label={lob.is_active ? "active" : "inactive"}
                    size="small"
                    color={lob.is_active ? "success" : "default"}
                    variant="outlined"
                  />
                </TableCell>
                <TableCell align="right">
                  <Button size="small" onClick={() => navigate(`/lobs/${lob.id}`)}>
                    Open
                  </Button>
                  <Button
                    size="small"
                    color="inherit"
                    onClick={() => toggleActiveMutation.mutate(lob)}
                  >
                    {lob.is_active ? "Deactivate" : "Activate"}
                  </Button>
                  <Button size="small" color="error" onClick={() => setDeleteTarget(lob)}>
                    Delete
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Paper>

      <DeleteLobDialog lob={deleteTarget} onClose={() => setDeleteTarget(null)} />

      <Dialog open={dialogOpen} onClose={() => setDialogOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Add Line of Business</DialogTitle>
        <DialogContent>
          <Stack spacing={2} sx={{ mt: 1 }}>
            <TextField
              label="Name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              fullWidth
              autoFocus
            />
            <TextField
              label="Description"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              fullWidth
              multiline
              minRows={2}
            />
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setDialogOpen(false)}>Cancel</Button>
          <Button
            variant="contained"
            disabled={!name.trim() || createMutation.isPending}
            onClick={() => createMutation.mutate()}
          >
            Create
          </Button>
        </DialogActions>
      </Dialog>
    </Stack>
  );
}
