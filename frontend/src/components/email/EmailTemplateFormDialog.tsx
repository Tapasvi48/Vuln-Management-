import { useState } from "react";
import {
  Alert,
  Autocomplete,
  Box,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Contact,
  EmailTemplate,
  EmailTemplatePreview,
  LineOfBusiness,
  ScopeField,
  SendResult,
  createEmailTemplate,
  listContacts,
  updateEmailTemplate,
} from "../../api/client";
import { ScopeEditor, ScopeValue } from "../scope/ScopeEditor";
import { ScopeCountPanel } from "../scope/ScopeCountPanel";
import { EmailPreviewContent } from "./EmailPreviewContent";
import { MergeFieldEditor } from "./MergeFieldEditor";

function currentPayload(
  name: string,
  subject: string,
  body: string,
  scope: ScopeValue,
  toIds: string[],
  ccIds: string[]
) {
  return {
    name: name.trim(),
    subject: subject.trim(),
    body,
    scope_mode: scope.scope_mode,
    scope_lob_id: scope.scope_lob_id,
    scope_filters: scope.scope_filters,
    to_contact_ids: toIds,
    cc_contact_ids: ccIds,
  };
}

/** MUI Autocomplete over the contact list, storing/emitting contact ids. */
function ContactMultiSelect({
  label,
  placeholder,
  contacts,
  selectedIds,
  onChange,
}: {
  label: string;
  placeholder: string;
  contacts: Contact[];
  selectedIds: string[];
  onChange: (ids: string[]) => void;
}) {
  const value = contacts.filter((c) => selectedIds.includes(c.id));
  return (
    <Autocomplete
      multiple
      options={contacts}
      value={value}
      onChange={(_e, next) => onChange(next.map((c) => c.id))}
      getOptionLabel={(c) => c.name}
      isOptionEqualToValue={(a, b) => a.id === b.id}
      renderOption={(props, c) => (
        <li {...props} key={c.id}>
          <Box sx={{ display: "flex", flexDirection: "column" }}>
            <span style={{ fontSize: 13 }}>{c.name}</span>
            <span className="mono muted" style={{ fontSize: 11 }}>
              {c.email}
              {c.lob_name ? ` · ${c.lob_name}` : " · global"}
            </span>
          </Box>
        </li>
      )}
      renderTags={(tagValue, getTagProps) =>
        tagValue.map((c, index) => (
          <Chip
            {...getTagProps({ index })}
            key={c.id}
            size="small"
            label={c.name}
          />
        ))
      }
      renderInput={(params) => (
        <TextField {...params} label={label} placeholder={value.length ? "" : placeholder} />
      )}
    />
  );
}

/**
 * Create/edit dialog for an email template: name, subject/body with a rich editor, the shared
 * ScopeEditor with a live match count, explicit To/Cc recipients, a persist-then-preview that
 * shows the actual rendered email, and a send-now flow.
 */
export function EmailTemplateFormDialog({
  template,
  lobs,
  fields,
  defaultLobId,
  onClose,
  previewFn,
  sendFn,
}: {
  template: EmailTemplate | null;
  lobs: LineOfBusiness[];
  fields: ScopeField[];
  defaultLobId: string | null;
  onClose: () => void;
  previewFn: (id: string) => Promise<EmailTemplatePreview>;
  sendFn: (id: string) => Promise<SendResult>;
}) {
  const queryClient = useQueryClient();
  const [templateId, setTemplateId] = useState<string | null>(template?.id ?? null);
  const [name, setName] = useState(template?.name ?? "");
  const [subject, setSubject] = useState(template?.subject ?? "");
  const [body, setBody] = useState(template?.body ?? "");
  const [scope, setScope] = useState<ScopeValue>({
    scope_mode: template?.scope_mode ?? "lob",
    scope_lob_id: template?.scope_lob_id ?? defaultLobId,
    scope_filters: template?.scope_filters ?? {},
  });
  const [toIds, setToIds] = useState<string[]>(template?.to_contact_ids ?? []);
  const [ccIds, setCcIds] = useState<string[]>(template?.cc_contact_ids ?? []);

  const contactsQuery = useQuery({ queryKey: ["contacts"], queryFn: () => listContacts() });
  const contacts = (contactsQuery.data ?? []) as Contact[];

  const [preview, setPreview] = useState<EmailTemplatePreview | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [sendResult, setSendResult] = useState<SendResult | null>(null);
  const [sendLoading, setSendLoading] = useState(false);
  const [sendConfirm, setSendConfirm] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  const invalidate = () =>
    queryClient.invalidateQueries({ queryKey: ["email-templates"] });

  const persist = async (): Promise<string> => {
    const payload = currentPayload(name, subject, body, scope, toIds, ccIds);
    let id = templateId;
    if (id) {
      await updateEmailTemplate(id, payload);
    } else {
      const saved = await createEmailTemplate(payload);
      id = saved.id;
      setTemplateId(id);
    }
    invalidate();
    return id;
  };

  const doPreview = async () => {
    setPreviewLoading(true);
    setPreviewError(null);
    try {
      const id = await persist();
      const result = await previewFn(id);
      setPreview(result);
    } catch (error) {
      setPreviewError((error as Error).message);
    } finally {
      setPreviewLoading(false);
    }
  };

  const doSend = async () => {
    setSendConfirm(false);
    setSendLoading(true);
    setSaveError(null);
    try {
      const id = await persist();
      const result = await sendFn(id);
      setSendResult(result);
    } catch (error) {
      setSaveError((error as Error).message);
    } finally {
      setSendLoading(false);
    }
  };

  const doSave = async () => {
    setSaving(true);
    setSaveError(null);
    try {
      await persist();
      onClose();
    } catch (error) {
      setSaveError((error as Error).message);
      setSaving(false);
    }
  };

  const canSend = toIds.length > 0;

  return (
    <Dialog open onClose={onClose} maxWidth="lg" fullWidth>
      <DialogTitle>{template ? `Edit ${template.name}` : "New email template"}</DialogTitle>
      <DialogContent dividers>
        <Stack spacing={2.5} sx={{ mt: 0.5 }}>
          {saveError && <Alert severity="error">{saveError}</Alert>}

          <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
            <TextField
              label="Name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              fullWidth
              autoFocus
            />
            <TextField
              label="Subject"
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              fullWidth
              helperText="Supports {{lob}}, {{count}}, {{date}}, {{severity_breakdown}}, {{table}}"
            />
          </Stack>

          <div>
            <span className="cap" style={{ display: "block", marginBottom: 8 }}>
              Scope
            </span>
            <Stack spacing={1.25}>
              <ScopeEditor value={scope} lobs={lobs} fields={fields} onChange={setScope} />
              <ScopeCountPanel scope={scope} />
            </Stack>
          </div>

          <div>
            <span className="cap" style={{ display: "block", marginBottom: 8 }}>
              Recipients
            </span>
            <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
              <Box sx={{ flex: 1 }}>
                <ContactMultiSelect
                  label="To"
                  placeholder="Add contacts…"
                  contacts={contacts}
                  selectedIds={toIds}
                  onChange={setToIds}
                />
              </Box>
              <Box sx={{ flex: 1 }}>
                <ContactMultiSelect
                  label="Cc"
                  placeholder="Add contacts…"
                  contacts={contacts}
                  selectedIds={ccIds}
                  onChange={setCcIds}
                />
              </Box>
            </Stack>
            <Typography variant="caption" color="text.secondary" sx={{ mt: 0.75, display: "block" }}>
              The digest is sent as one email — To contacts are addressed, Cc contacts are copied.
              At least one To contact is required to send.
            </Typography>
          </div>

          <div>
            <span className="cap" style={{ display: "block", marginBottom: 8 }}>
              Body
            </span>
            <MergeFieldEditor value={body} onChange={setBody} />
            <Typography variant="caption" color="text.secondary" sx={{ mt: 0.75, display: "block" }}>
              Use <b>Insert field</b> for the merge fields. The vulnerability table is added at
              the end automatically if you don't place {"{{table}}"} yourself.
            </Typography>
          </div>

          <Stack direction="row" spacing={1}>
            <Button
              variant="outlined"
              disabled={!name.trim() || !subject.trim() || previewLoading || saving}
              onClick={doPreview}
            >
              {previewLoading ? "Rendering…" : preview ? "Refresh preview" : "Preview email"}
            </Button>
            <Button
              variant="contained"
              color="error"
              disabled={!name.trim() || !subject.trim() || !canSend || sendLoading || saving}
              onClick={() => setSendConfirm(true)}
            >
              {sendLoading ? "Sending…" : "Send now"}
            </Button>
            {!canSend && (
              <Typography variant="caption" color="text.secondary" sx={{ alignSelf: "center" }}>
                Add a To contact to enable sending.
              </Typography>
            )}
          </Stack>

          {previewError && <Alert severity="error">{previewError}</Alert>}

          {preview && (
            <Box sx={{ border: "1px solid var(--line)", borderRadius: "var(--r-lg)", p: 2 }}>
              <span className="cap" style={{ display: "block", marginBottom: 10 }}>
                Email preview
              </span>
              <EmailPreviewContent preview={preview} />
            </Box>
          )}
        </Stack>
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={onClose}>Cancel</Button>
        <Button
          variant="contained"
          disabled={!name.trim() || !subject.trim() || saving}
          onClick={doSave}
        >
          {template ? "Save" : "Create"}
        </Button>
      </DialogActions>

      <Dialog open={sendConfirm} onClose={() => setSendConfirm(false)}>
        <DialogTitle>Send this template now?</DialogTitle>
        <DialogContent>
          <Box sx={{ fontSize: 13.5, color: "text.secondary" }}>
            This emails the {toIds.length} To
            {ccIds.length > 0 ? ` and ${ccIds.length} Cc` : ""} recipient
            {toIds.length + ccIds.length === 1 ? "" : "s"} immediately, rendered from the template
            exactly as saved.
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setSendConfirm(false)}>Cancel</Button>
          <Button color="error" variant="contained" onClick={doSend}>
            Send now
          </Button>
        </DialogActions>
      </Dialog>

      <Dialog open={sendResult !== null} onClose={() => setSendResult(null)}>
        <DialogTitle>Send result</DialogTitle>
        <DialogContent>
          <Stack spacing={1}>
            <Box>
              <span className="chip c-record">{sendResult?.sent ?? 0} sent</span>{" "}
              <span className="chip c-issue">{(sendResult?.failed ?? []).length} failed</span>
            </Box>
            {(sendResult?.failed ?? []).length > 0 && (
              <Box sx={{ display: "flex", flexDirection: "column", gap: 0.75 }}>
                {sendResult?.failed.map((f) => (
                  <Box key={f.recipient} sx={{ fontSize: 13 }}>
                    <span className="mono" style={{ fontSize: 12 }}>
                      {f.recipient}
                    </span>{" "}
                    <span className="muted">{f.error}</span>
                  </Box>
                ))}
              </Box>
            )}
            <p className="hint" style={{ margin: 0 }}>
              Every attempt is logged to the notification log regardless of outcome.
            </p>
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setSendResult(null)}>Close</Button>
        </DialogActions>
      </Dialog>
    </Dialog>
  );
}
