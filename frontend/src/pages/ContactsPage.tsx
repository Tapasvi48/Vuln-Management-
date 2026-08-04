import { useState } from "react";
import {
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Stack,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import { Icon } from "../components/uvm/Icon";
import { ConfirmDeleteDialog } from "../components/dialogs/ConfirmDeleteDialog";
import { ContactFormDialog } from "../components/contacts/ContactFormDialog";
import { scopeSummary } from "../components/scope/ScopeEditor";
import {
  Contact,
  LineOfBusiness,
  ScopeField,
  deleteContact,
  listContacts,
  listLobs,
  listScopeFields,
} from "../api/client";

function ContactDetailDialog({
  contact,
  onClose,
  onEdit,
}: {
  contact: Contact;
  onClose: () => void;
  onEdit: () => void;
}) {
  const rows: [string, string | null][] = [
    ["Name", contact.name],
    ["Email", contact.email],
    ["Type", contact.contact_type_name],
    ["Line of business", contact.lob_name],
    ["Scope", scopeSummary(contact)],
    ["Created", contact.created_at ? new Date(contact.created_at).toLocaleString() : null],
  ];
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{contact.name}</DialogTitle>
      <DialogContent dividers>
        <Stack spacing={1.25}>
          {rows.map(([label, value]) => (
            <div key={label} style={{ display: "grid", gridTemplateColumns: "150px 1fr", gap: 12 }}>
              <span className="cap" style={{ paddingTop: 3 }}>
                {label}
              </span>
              <span className="muted" style={{ fontSize: 14 }}>
                {value ?? <span className="dash">—</span>}
              </span>
            </div>
          ))}
        </Stack>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={onClose}>Close</Button>
        <Button variant="contained" onClick={onEdit}>
          Edit
        </Button>
      </DialogActions>
    </Dialog>
  );
}

export function ContactsPage() {
  const queryClient = useQueryClient();
  const [form, setForm] = useState<{ contact: Contact | null; defaultLobId: string | null } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Contact | null>(null);
  const [detail, setDetail] = useState<Contact | null>(null);

  const contactsQuery = useQuery({ queryKey: ["contacts"], queryFn: () => listContacts() });
  const lobsQuery = useQuery({ queryKey: ["lobs"], queryFn: () => listLobs() });
  const fieldsQuery = useQuery({ queryKey: ["scope-fields"], queryFn: listScopeFields });

  const contacts = (contactsQuery.data ?? []) as Contact[];
  const lobs = (lobsQuery.data ?? []) as LineOfBusiness[];
  const fields = (fieldsQuery.data ?? []) as ScopeField[];

  const deleteMutation = useMutation({
    mutationFn: (id: string) => deleteContact(id),
    onSuccess: () => {
      setDeleteTarget(null);
      setDetail(null);
      queryClient.invalidateQueries({ queryKey: ["contacts"] });
    },
  });

  const groups = new Map<string, { lobId: string | null; lobName: string; contacts: Contact[] }>();
  const globalGroup: Contact[] = [];
  for (const contact of contacts) {
    if (!contact.lob_id) {
      globalGroup.push(contact);
      continue;
    }
    const key = contact.lob_id;
    let group = groups.get(key);
    if (!group) {
      group = { lobId: key, lobName: contact.lob_name ?? "Line of business", contacts: [] };
      groups.set(key, group);
    }
    group.contacts.push(contact);
  }
  const ordered = [...groups.values()].sort((a, b) => a.lobName.localeCompare(b.lobName));

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Contacts"
        description="Who should receive vulnerability digests, and which subset of groups each person's email covers."
        actions={
          <Button
            variant="contained"
            startIcon={<Icon name="plus" size={15} strokeWidth={2} />}
            onClick={() => setForm({ contact: null, defaultLobId: null })}
          >
            Add contact
          </Button>
        }
      />

      {contactsQuery.isLoading ? (
        <section className="tablewrap">
          <div className="tscroll">
            <table>
              <tbody>
                <tr>
                  <td className="empty">Loading…</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      ) : contacts.length === 0 ? (
        <section className="tablewrap">
          <div className="tscroll">
            <table>
              <tbody>
                <tr>
                  <td className="empty">No contacts yet. Add a contact to start building email digests.</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      ) : (
        <>
          {globalGroup.length > 0 && (
            <LobSection
              title="Admin / Global"
              contacts={globalGroup}
              onRowClick={(c) => setDetail(c)}
              onEdit={(c) => setForm({ contact: c, defaultLobId: null })}
              onDelete={(c) => setDeleteTarget(c)}
            />
          )}
          {ordered.map((group) => (
            <LobSection
              key={group.lobId}
              title={group.lobName}
              contacts={group.contacts}
              onRowClick={(c) => setDetail(c)}
              onEdit={(c) => setForm({ contact: c, defaultLobId: null })}
              onDelete={(c) => setDeleteTarget(c)}
            />
          ))}
        </>
      )}

      {form && (
        <ContactFormDialog
          contact={form.contact}
          lobs={lobs}
          fields={fields}
          defaultLobId={form.defaultLobId}
          onClose={() => setForm(null)}
        />
      )}

      {detail && (
        <ContactDetailDialog
          contact={detail}
          onClose={() => setDetail(null)}
          onEdit={() => {
            setForm({ contact: detail, defaultLobId: null });
            setDetail(null);
          }}
        />
      )}

      <ConfirmDeleteDialog
        open={deleteTarget !== null}
        title={`Delete ${deleteTarget?.name}?`}
        description="This removes the contact from every email template. Templates are not changed, but this person will stop receiving digests."
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && deleteMutation.mutate(deleteTarget.id)}
        pending={deleteMutation.isPending}
      />
    </Stack>
  );
}

function LobSection({
  title,
  contacts,
  onRowClick,
  onEdit,
  onDelete,
}: {
  title: string;
  contacts: Contact[];
  onRowClick: (contact: Contact) => void;
  onEdit: (contact: Contact) => void;
  onDelete: (contact: Contact) => void;
}) {
  return (
    <section className="tablewrap">
      <div className="tbar">
        <span className="cap">{title}</span>
        <span className="r" style={{ marginLeft: "auto", color: "var(--fg-3)", fontSize: 12 }}>
          {contacts.length}
        </span>
      </div>
      <div className="tscroll">
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Email</th>
              <th>Type</th>
              <th>Scope</th>
              <th style={{ textAlign: "right" }}></th>
            </tr>
          </thead>
          <tbody>
            {contacts.map((contact) => (
              <tr key={contact.id} className="clickable" onClick={() => onRowClick(contact)}>
                <td>
                  <div className="cellname">
                    <span className="vicon" style={{ flex: "none" }}>
                      <Icon name="user" size={13} strokeWidth={1.9} />
                    </span>
                    <span className="t">{contact.name}</span>
                  </div>
                </td>
                <td className="mono" style={{ fontSize: 13 }}>
                  {contact.email}
                </td>
                <td className="muted">
                  {contact.contact_type_name ?? <span className="dash">—</span>}
                </td>
                <td className="muted">{scopeSummary(contact)}</td>
                <td
                  style={{ textAlign: "right", whiteSpace: "nowrap" }}
                  onClick={(e) => e.stopPropagation()}
                >
                  <button
                    className="iconbtn"
                    aria-label={`Edit ${contact.name}`}
                    onClick={() => onEdit(contact)}
                  >
                    <Icon name="pencil" size={14} strokeWidth={1.8} />
                  </button>
                  <button
                    className="iconbtn"
                    aria-label={`Delete ${contact.name}`}
                    onClick={() => onDelete(contact)}
                  >
                    <Icon name="trash" size={14} strokeWidth={1.8} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
