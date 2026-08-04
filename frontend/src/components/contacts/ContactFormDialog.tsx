import { useState } from "react";
import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Menu,
  MenuItem,
  Stack,
  TextField,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Contact,
  LineOfBusiness,
  ScopeField,
  createContact,
  listContactTypes,
  updateContact,
} from "../../api/client";
import { Icon } from "../uvm/Icon";
import { ScopeEditor, ScopeValue } from "../scope/ScopeEditor";

/**
 * Create/edit dialog for a contact: identity fields (name/email/type), the contact's home
 * LOB, and the shared ScopeEditor. `contact === null` creates a new one - optionally
 * pre-scoped to `defaultLobId`.
 */
export function ContactFormDialog({
  contact,
  lobs,
  fields,
  defaultLobId,
  onClose,
}: {
  contact: Contact | null;
  lobs: LineOfBusiness[];
  fields: ScopeField[];
  defaultLobId: string | null;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const [name, setName] = useState(contact?.name ?? "");
  const [email, setEmail] = useState(contact?.email ?? "");
  const [contactTypeId, setContactTypeId] = useState<string | null>(
    contact?.contact_type_id ?? null
  );
  const [lobId, setLobId] = useState<string | null>(contact?.lob_id ?? defaultLobId);
  const [scope, setScope] = useState<ScopeValue>({
    scope_mode: contact?.scope_mode ?? "lob",
    scope_lob_id: contact?.scope_lob_id ?? defaultLobId,
    scope_filters: contact?.scope_filters ?? {},
  });

  const contactTypesQuery = useQuery({ queryKey: ["contact-types"], queryFn: listContactTypes });
  const contactTypes = (contactTypesQuery.data ?? []) as {
    id: string;
    label: string;
    scope: string;
  }[];

  const mutation = useMutation({
    mutationFn: () => {
      const payload = {
        name: name.trim(),
        email: email.trim(),
        role: null,
        contact_type_id: contactTypeId,
        lob_id: lobId,
        scope_mode: scope.scope_mode,
        scope_lob_id: scope.scope_lob_id,
        scope_filters: scope.scope_filters,
      };
      return contact ? updateContact(contact.id, payload) : createContact(payload);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["contacts"] });
      onClose();
    },
  });

  const lobOptions = [{ id: "global", name: "Admin (global)" }, ...lobs];
  const currentLobName =
    lobOptions.find((lob) => lob.id === lobId)?.name ?? "Admin (global)";

  const selectedTypeLabel =
    contactTypes.find((t) => t.id === contactTypeId)?.label ?? "No type";

  return (
    <Dialog open onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle>{contact ? `Edit ${contact.name}` : "Add contact"}</DialogTitle>
      <DialogContent dividers>
        <Stack spacing={2.5} sx={{ mt: 0.5 }}>
          <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
            <TextField
              label="Name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              fullWidth
              autoFocus
            />
            <TextField
              label="Email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              fullWidth
              type="email"
            />
          </Stack>
          <Stack
            direction={{ xs: "column", sm: "row" }}
            spacing={2}
            alignItems={{ xs: "stretch", sm: "center" }}
          >
            <div>
              <span className="cap" style={{ display: "block", marginBottom: 6 }}>
                Contact type
              </span>
              <TypeMenu
                label={selectedTypeLabel}
                options={contactTypes}
                onSelect={(id) => setContactTypeId(id)}
              />
            </div>
            <div>
              <span className="cap" style={{ display: "block", marginBottom: 6 }}>
                Line of business
              </span>
              <LobMenu
                label={currentLobName}
                options={lobOptions}
                onSelect={(id) => setLobId(id === "global" ? null : id)}
              />
            </div>
          </Stack>
          <div>
            <span className="cap" style={{ display: "block", marginBottom: 8 }}>
              Email scope
            </span>
            <ScopeEditor value={scope} lobs={lobs} fields={fields} onChange={setScope} />
          </div>
          {mutation.isError && (
            <Alert severity="error">{(mutation.error as Error).message}</Alert>
          )}
        </Stack>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={onClose}>Cancel</Button>
        <Button
          variant="contained"
          disabled={!name.trim() || !email.trim() || mutation.isPending}
          onClick={() => mutation.mutate()}
        >
          {contact ? "Save" : "Create"}
        </Button>
      </DialogActions>
    </Dialog>
  );
}

function TypeMenu({
  label,
  options,
  onSelect,
}: {
  label: string;
  options: { id: string; label: string; scope: string }[];
  onSelect: (id: string | null) => void;
}) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  return (
    <>
      <button className="sel" onClick={(e) => setAnchor(e.currentTarget)}>
        {label}
        <Icon name="chevD" size={14} strokeWidth={1.9} />
      </button>
      <Menu
        open={Boolean(anchor)}
        anchorEl={anchor}
        onClose={() => setAnchor(null)}
        anchorOrigin={{ vertical: "bottom", horizontal: "left" }}
        transformOrigin={{ vertical: "top", horizontal: "left" }}
      >
        <MenuItem
          selected={label === "No type"}
          onClick={() => {
            onSelect(null);
            setAnchor(null);
          }}
        >
          No type
        </MenuItem>
        {options.map((t) => (
          <MenuItem
            key={t.id}
            selected={label === t.label}
            onClick={() => {
              onSelect(t.id);
              setAnchor(null);
            }}
          >
            {t.label}
            <span className="muted" style={{ marginLeft: 8, fontSize: 12 }}>
              {t.scope}
            </span>
          </MenuItem>
        ))}
      </Menu>
    </>
  );
}

function LobMenu({
  label,
  options,
  onSelect,
}: {
  label: string;
  options: { id: string; name: string }[];
  onSelect: (id: string) => void;
}) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  return (
    <>
      <button className="sel" onClick={(e) => setAnchor(e.currentTarget)}>
        {label}
        <Icon name="chevD" size={14} strokeWidth={1.9} />
      </button>
      <Menu
        open={Boolean(anchor)}
        anchorEl={anchor}
        onClose={() => setAnchor(null)}
        anchorOrigin={{ vertical: "bottom", horizontal: "left" }}
        transformOrigin={{ vertical: "top", horizontal: "left" }}
      >
        {options.map((lob) => (
          <MenuItem
            key={lob.id}
            selected={label === lob.name}
            onClick={() => {
              onSelect(lob.id);
              setAnchor(null);
            }}
          >
            {lob.name}
          </MenuItem>
        ))}
      </Menu>
    </>
  );
}
