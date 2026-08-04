import { useState } from "react";
import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  Stack,
  TextField,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import { Icon } from "../components/uvm/Icon";
import { ConfirmDeleteDialog } from "../components/dialogs/ConfirmDeleteDialog";
import {
  ContactType,
  ContactTypeUpdate,
  createContactType,
  deleteContactType,
  listContactTypes,
  updateContactType,
} from "../api/client";

const SCOPES = ["lob", "oem", "global"];

function TypeFormDialog({
  editing,
  onClose,
}: {
  editing: ContactType | null;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const [label, setLabel] = useState(editing?.label ?? "");
  const [key, setKey] = useState(editing?.key ?? "");
  const [scope, setScope] = useState(editing?.scope ?? "lob");
  const [error, setError] = useState<string | null>(null);

  const mutation = useMutation({
    mutationFn: () =>
      editing
        ? updateContactType(editing.id, { label, scope } as ContactTypeUpdate)
        : createContactType({ label, key, scope }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["contact-types"] });
      onClose();
    },
    onError: (e: unknown) => {
      const message =
        (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail ??
        "Failed to save contact type";
      setError(message);
    },
  });

  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{editing ? `Edit ${editing.label}` : "Add contact type"}</DialogTitle>
      <DialogContent dividers>
        <Stack spacing={2.5} sx={{ mt: 0.5 }}>
          {error && (
            <Alert severity="error" onClose={() => setError(null)}>
              {error}
            </Alert>
          )}
          <TextField
            label="Label"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            fullWidth
            autoFocus
            disabled={editing?.is_builtin}
            helperText={editing?.is_builtin ? "Built-in types cannot be renamed." : "e.g. OEM, SPOC"}
          />
          <TextField
            label="Key"
            value={key}
            onChange={(e) => setKey(e.target.value)}
            fullWidth
            disabled={Boolean(editing)}
            helperText={
              editing
                ? "The key is fixed once the type is created."
                : "Lowercase identifier, e.g. oem, spoc. Spaces become underscores."
            }
          />
          <div>
            <span className="cap" style={{ display: "block", marginBottom: 6 }}>
              Scope
            </span>
            <select
              className="input"
              value={scope}
              onChange={(e) => setScope(e.target.value)}
              aria-label="Scope"
            >
              {SCOPES.map((s) => (
                <option key={s} value={s}>
                  {s === "lob" ? "Line of business" : s === "oem" ? "OEM" : "Global"}
                </option>
              ))}
            </select>
          </div>
        </Stack>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={onClose}>Cancel</Button>
        <Button
          variant="contained"
          disabled={!label.trim() || (!editing && !key.trim()) || mutation.isPending}
          onClick={() => mutation.mutate()}
        >
          {editing ? "Save" : "Create"}
        </Button>
      </DialogActions>
    </Dialog>
  );
}

export function ContactTypesPage() {
  const queryClient = useQueryClient();
  const [form, setForm] = useState<{ editing: ContactType | null } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<ContactType | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const typesQuery = useQuery({ queryKey: ["contact-types"], queryFn: listContactTypes });
  const types = (typesQuery.data ?? []) as ContactType[];

  const deleteMutation = useMutation({
    mutationFn: (id: string) => deleteContactType(id),
    onSuccess: () => {
      setDeleteTarget(null);
      queryClient.invalidateQueries({ queryKey: ["contact-types"] });
    },
    onError: (e: unknown) => {
      const message =
        (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail ??
        "Failed to delete contact type";
      setDeleteTarget(null);
      setDeleteError(message);
    },
  });

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Contact types"
        description="Labels a contact can carry - e.g. OEM, SPOC, Account Manager. A LOB-scoped type can only be attached to a line of business, an OEM-scoped type to a vendor."
        actions={
          <Button
            variant="contained"
            startIcon={<Icon name="plus" size={15} strokeWidth={2} />}
            onClick={() => setForm({ editing: null })}
          >
            Add type
          </Button>
        }
      />

      <section className="tablewrap">
        <div className="tbar">
          <span className="cap">Types</span>
          <span className="r" style={{ marginLeft: "auto", color: "var(--fg-3)", fontSize: 12 }}>
            {types.length}
          </span>
        </div>
        <div className="tscroll">
          <table>
            <thead>
              <tr>
                <th>Label</th>
                <th>Key</th>
                <th>Scope</th>
                <th>In use</th>
                <th style={{ textAlign: "right" }}></th>
              </tr>
            </thead>
            <tbody>
              {typesQuery.isLoading ? (
                <tr>
                  <td colSpan={5} className="empty">
                    Loading…
                  </td>
                </tr>
              ) : types.length === 0 ? (
                <tr>
                  <td colSpan={5} className="empty">
                    No contact types yet. Add one to start labelling contacts.
                  </td>
                </tr>
              ) : (
                types.map((type) => (
                  <tr key={type.id}>
                    <td>
                      <div className="cellname">
                        <span className="vicon" style={{ flex: "none" }}>
                          <Icon name="user" size={13} strokeWidth={1.9} />
                        </span>
                        <span className="t">{type.label}</span>
                        {type.is_builtin && (
                          <span className="chip chip-out" style={{ marginLeft: 6 }}>
                            built in
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {type.key}
                    </td>
                    <td>
                      <span className={`chip ${type.scope === "oem" ? "c-resource" : type.scope === "global" ? "c-user" : "c-net"}`}>
                        {type.scope === "lob"
                          ? "Line of business"
                          : type.scope === "oem"
                            ? "OEM"
                            : "Global"}
                      </span>
                    </td>
                    <td className="muted">
                      {type.in_use} contact{type.in_use === 1 ? "" : "s"}
                    </td>
                    <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                      <button
                        className="iconbtn"
                        aria-label={`Edit ${type.label}`}
                        onClick={() => setForm({ editing: type })}
                      >
                        <Icon name="pencil" size={14} strokeWidth={1.8} />
                      </button>
                      <button
                        className="iconbtn"
                        aria-label={`Delete ${type.label}`}
                        disabled={type.is_builtin}
                        style={type.is_builtin ? { opacity: 0.35 } : undefined}
                        onClick={() => setDeleteTarget(type)}
                      >
                        <Icon name="trash" size={14} strokeWidth={1.8} />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {form && <TypeFormDialog editing={form.editing} onClose={() => setForm(null)} />}

      <Dialog open={deleteError !== null} onClose={() => setDeleteError(null)}>
        <DialogTitle>Cannot delete contact type</DialogTitle>
        <DialogContent>
          <DialogContentText>{deleteError}</DialogContentText>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setDeleteError(null)}>Close</Button>
        </DialogActions>
      </Dialog>

      <ConfirmDeleteDialog
        open={deleteTarget !== null}
        title={`Delete "${deleteTarget?.label}"?`}
        description="Contacts currently using this type will keep it until reassigned. This cannot be undone."
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && deleteMutation.mutate(deleteTarget.id)}
        pending={deleteMutation.isPending}
      />
    </Stack>
  );
}
