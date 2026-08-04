import { Button, Dialog, DialogActions, DialogContent, DialogContentText, DialogTitle } from "@mui/material";

/**
 * The standard destructive-confirm dialog used by the console (same pattern as
 * LobWorkspacePage's ConfirmDeleteDialog) - surfaced here so Contacts / Email templates /
 * the LOB Contacts tab share one implementation.
 */
export function ConfirmDeleteDialog({
  open,
  title,
  description,
  onCancel,
  onConfirm,
  pending,
  confirmLabel = "Delete",
}: {
  open: boolean;
  title: string;
  description: string;
  onCancel: () => void;
  onConfirm: () => void;
  pending: boolean;
  confirmLabel?: string;
}) {
  return (
    <Dialog open={open} onClose={onCancel}>
      <DialogTitle>{title}</DialogTitle>
      <DialogContent>
        <DialogContentText>{description}</DialogContentText>
      </DialogContent>
      <DialogActions>
        <Button onClick={onCancel}>Cancel</Button>
        <Button color="error" variant="contained" disabled={pending} onClick={onConfirm}>
          {confirmLabel}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
