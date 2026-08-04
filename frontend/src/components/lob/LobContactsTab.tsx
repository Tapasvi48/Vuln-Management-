import { useState } from "react";
import { Stack } from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { Icon } from "../uvm/Icon";
import { ConfirmDeleteDialog } from "../dialogs/ConfirmDeleteDialog";
import { ContactFormDialog } from "../contacts/ContactFormDialog";
import { scopeSummary } from "../scope/ScopeEditor";
import {
  Contact,
  LineOfBusiness,
  ScopeField,
  deleteContact,
  listContacts,
  listLobs,
  listScopeFields,
} from "../../api/client";

/**
 * The "Contacts" tab inside a LOB workspace: this LOB's contacts (add/edit/delete), each
 * pre-scoped to the LOB, plus the shortcut to that LOB's email templates.
 */
export function LobContactsTab({ lobId, lobName }: { lobId: string; lobName: string }) {
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [form, setForm] = useState<{ contact: Contact | null; defaultLobId: string | null } | null>(
    null
  );
  const [deleteTarget, setDeleteTarget] = useState<Contact | null>(null);

  const contactsQuery = useQuery({
    queryKey: ["contacts", lobId],
    queryFn: () => listContacts(lobId),
  });
  const lobsQuery = useQuery({ queryKey: ["lobs"], queryFn: () => listLobs() });
  const fieldsQuery = useQuery({ queryKey: ["scope-fields"], queryFn: listScopeFields });

  const contacts = (contactsQuery.data ?? []) as Contact[];
  const lobs = (lobsQuery.data ?? []) as LineOfBusiness[];
  const fields = (fieldsQuery.data ?? []) as ScopeField[];

  const deleteMutation = useMutation({
    mutationFn: (id: string) => deleteContact(id),
    onSuccess: () => {
      setDeleteTarget(null);
      queryClient.invalidateQueries({ queryKey: ["contacts"] });
      queryClient.invalidateQueries({ queryKey: ["contacts", lobId] });
    },
  });

  return (
    <Stack spacing={3}>
      <section className="tablewrap">
        <div className="tbar">
          <span className="cap">Contacts — {lobName}</span>
          <span style={{ marginLeft: "auto", display: "flex", gap: 8 }}>
            <button className="btn btn-ghost" onClick={() => navigate(`/email-templates?lob=${lobId}`)}>
              <Icon name="mail" size={15} strokeWidth={1.9} /> Email templates
            </button>
            <button
              className="btn btn-primary"
              onClick={() => setForm({ contact: null, defaultLobId: lobId })}
            >
              <Icon name="plus" size={15} strokeWidth={2} /> Add contact
            </button>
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
              {contactsQuery.isLoading ? (
                <tr>
                  <td colSpan={5} className="empty">
                    Loading…
                  </td>
                </tr>
              ) : contacts.length === 0 ? (
                <tr>
                  <td colSpan={5} className="empty">
                    No contacts for this LOB yet. Add one to start building email digests.
                  </td>
                </tr>
              ) : (
                contacts.map((contact) => (
                  <tr key={contact.id}>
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
                    <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                      <button
                        className="iconbtn"
                        aria-label={`Edit ${contact.name}`}
                        onClick={() => setForm({ contact, defaultLobId: null })}
                      >
                        <Icon name="pencil" size={14} strokeWidth={1.8} />
                      </button>
                      <button
                        className="iconbtn"
                        aria-label={`Delete ${contact.name}`}
                        onClick={() => setDeleteTarget(contact)}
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

      {form && (
        <ContactFormDialog
          contact={form.contact}
          lobs={lobs}
          fields={fields}
          defaultLobId={form.defaultLobId}
          onClose={() => setForm(null)}
        />
      )}

      <ConfirmDeleteDialog
        open={deleteTarget !== null}
        title={`Delete ${deleteTarget?.name}?`}
        description="This removes the contact from every email template for this LOB."
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && deleteMutation.mutate(deleteTarget.id)}
        pending={deleteMutation.isPending}
      />
    </Stack>
  );
}
