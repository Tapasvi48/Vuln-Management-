import { useState } from "react";
import { Alert, Box, Button, Dialog, DialogActions, DialogContent, DialogTitle, Stack } from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import { PageHeader } from "../components/layout/PageHeader";
import { Icon } from "../components/uvm/Icon";
import { ConfirmDeleteDialog } from "../components/dialogs/ConfirmDeleteDialog";
import { EmailTemplateFormDialog } from "../components/email/EmailTemplateFormDialog";
import { EmailPreviewContent } from "../components/email/EmailPreviewContent";
import { scopeSummary } from "../components/scope/ScopeEditor";
import {
  EmailTemplate,
  EmailTemplatePreview,
  LineOfBusiness,
  ScopeField,
  SendResult,
  deleteEmailTemplate,
  listEmailTemplates,
  listLobs,
  listScopeFields,
  previewEmailTemplate,
  sendEmailTemplate,
} from "../api/client";

function formatDate(iso: string): string {
  return new Date(iso).toLocaleDateString();
}

function SendResultDialog({
  result,
  onClose,
}: {
  result: SendResult | null;
  onClose: () => void;
}) {
  return (
    <Dialog open={result !== null} onClose={onClose}>
      <DialogTitle>Send result</DialogTitle>
      <DialogContent>
        <Stack spacing={1}>
          <Box>
            <span className="chip c-record">{result?.sent ?? 0} sent</span>{" "}
            <span className="chip c-issue">{(result?.failed ?? []).length} failed</span>
          </Box>
          {(result?.failed ?? []).length > 0 && (
            <Box sx={{ display: "flex", flexDirection: "column", gap: 0.75 }}>
              {result?.failed.map((f) => (
                <Box key={f.recipient} sx={{ fontSize: 13 }}>
                  <span className="mono" style={{ fontSize: 12 }}>
                    {f.recipient}
                  </span>{" "}
                  <span className="muted">{f.error}</span>
                </Box>
              ))}
            </Box>
          )}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Close</Button>
      </DialogActions>
    </Dialog>
  );
}

export function EmailTemplatesPage() {
  const queryClient = useQueryClient();
  const [searchParams] = useSearchParams();
  const lobId = searchParams.get("lob");

  const [editor, setEditor] = useState<{
    template: EmailTemplate | null;
    defaultLobId: string | null;
  } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<EmailTemplate | null>(null);
  const [sendTarget, setSendTarget] = useState<EmailTemplate | null>(null);
  const [sendResult, setSendResult] = useState<SendResult | null>(null);
  const [previewTarget, setPreviewTarget] = useState<EmailTemplate | null>(null);

  const templatesQuery = useQuery({
    queryKey: ["email-templates", lobId ?? undefined],
    queryFn: () => listEmailTemplates(lobId ?? undefined),
  });
  const lobsQuery = useQuery({ queryKey: ["lobs"], queryFn: () => listLobs() });
  const fieldsQuery = useQuery({ queryKey: ["scope-fields"], queryFn: listScopeFields });

  const templates = (templatesQuery.data ?? []) as EmailTemplate[];
  const lobs = (lobsQuery.data ?? []) as LineOfBusiness[];
  const fields = (fieldsQuery.data ?? []) as ScopeField[];

  const deleteMutation = useMutation({
    mutationFn: (id: string) => deleteEmailTemplate(id),
    onSuccess: () => {
      setDeleteTarget(null);
      queryClient.invalidateQueries({ queryKey: ["email-templates"] });
    },
  });

  const sendMutation = useMutation({
    mutationFn: (id: string) => sendEmailTemplate(id),
    onSuccess: (result) => {
      setSendTarget(null);
      setSendResult(result);
    },
  });

  const previewQuery = useQuery({
    queryKey: ["email-template-preview", previewTarget?.id],
    queryFn: () => previewEmailTemplate(previewTarget!.id),
    enabled: previewTarget !== null,
  });

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Email templates"
        description="Digest emails rendered from a vulnerability scope. Recipients are contacts; every send is logged."
        actions={
          <Stack direction="row" spacing={1}>
            {lobId && (
              <Button
                variant="outlined"
                startIcon={<Icon name="plus" size={15} strokeWidth={2} />}
                onClick={() => setEditor({ template: null, defaultLobId: lobId })}
              >
                New template for this LOB
              </Button>
            )}
            <Button
              variant="contained"
              startIcon={<Icon name="plus" size={15} strokeWidth={2} />}
              onClick={() => setEditor({ template: null, defaultLobId: null })}
            >
              New template
            </Button>
          </Stack>
        }
      />

      {templatesQuery.isLoading ? (
        <p className="hint">Loading templates…</p>
      ) : templates.length === 0 ? (
        <div className="panel panel-p">
          <p className="hint" style={{ margin: 0 }}>
            No email templates yet. Create one to turn a vulnerability scope into a digest.
          </p>
        </div>
      ) : (
        <Stack spacing={2}>
          {templates.map((template) => (
            <div className="panel panel-p" key={template.id}>
              <div style={{ display: "flex", alignItems: "flex-start", gap: 12 }}>
                <span
                  className="lobmark"
                  style={{ background: "rgba(167,139,250,.16)", color: "#c4b5fd" }}
                >
                  <Icon name="mail" size={16} strokeWidth={1.7} />
                </span>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 8,
                      flexWrap: "wrap",
                    }}
                  >
                    <b style={{ fontSize: 14 }}>{template.name}</b>
                    <span className="chip chip-out">{scopeSummary(template)}</span>
                  </div>
                  <p className="mono" style={{ fontSize: 12, color: "var(--fg-2)", marginTop: 8 }}>
                    {template.subject}
                  </p>
                  <p className="hint" style={{ marginTop: 6 }}>
                    Updated {formatDate(template.updated_at)}
                  </p>
                </div>
                <Stack direction="row" spacing={1} sx={{ flex: "none" }}>
                  <Button
                    variant="outlined"
                    startIcon={<Icon name="binoc" size={14} strokeWidth={1.8} />}
                    onClick={() => setPreviewTarget(template)}
                  >
                    Preview
                  </Button>
                  <Button
                    variant="outlined"
                    startIcon={<Icon name="pencil" size={14} strokeWidth={1.8} />}
                    onClick={() => setEditor({ template, defaultLobId: null })}
                  >
                    Edit
                  </Button>
                  <Button
                    variant="contained"
                    color="primary"
                    startIcon={<Icon name="mail" size={14} strokeWidth={1.8} />}
                    onClick={() => setSendTarget(template)}
                  >
                    Send
                  </Button>
                  <button
                    className="iconbtn"
                    aria-label={`Delete ${template.name}`}
                    onClick={() => setDeleteTarget(template)}
                  >
                    <Icon name="trash" size={14} strokeWidth={1.8} />
                  </button>
                </Stack>
              </div>
            </div>
          ))}
        </Stack>
      )}

      {sendMutation.isError && (
        <Alert severity="error">{(sendMutation.error as Error).message}</Alert>
      )}

      {editor && (
        <EmailTemplateFormDialog
          template={editor.template}
          lobs={lobs}
          fields={fields}
          defaultLobId={editor.defaultLobId}
          onClose={() => setEditor(null)}
          previewFn={previewEmailTemplate}
          sendFn={sendEmailTemplate}
        />
      )}

      <ConfirmDeleteDialog
        open={deleteTarget !== null}
        title={`Delete ${deleteTarget?.name}?`}
        description="This permanently removes the template. No emails are sent and the notification log is untouched."
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && deleteMutation.mutate(deleteTarget.id)}
        pending={deleteMutation.isPending}
      />

      <ConfirmDeleteDialog
        open={sendTarget !== null}
        title={`Send ${sendTarget?.name} now?`}
        description="This emails every matching contact immediately, rendered from the template as saved."
        onCancel={() => setSendTarget(null)}
        onConfirm={() => sendTarget && sendMutation.mutate(sendTarget.id)}
        pending={sendMutation.isPending}
        confirmLabel="Send now"
      />

      <SendResultDialog result={sendResult} onClose={() => setSendResult(null)} />

      <Dialog
        open={previewTarget !== null}
        onClose={() => setPreviewTarget(null)}
        maxWidth="md"
        fullWidth
      >
        <DialogTitle>Preview · {previewTarget?.name}</DialogTitle>
        <DialogContent dividers>
          {previewQuery.isLoading ? (
            <p className="hint" style={{ margin: 0 }}>
              Rendering email…
            </p>
          ) : previewQuery.isError ? (
            <Alert severity="error">{(previewQuery.error as Error).message}</Alert>
          ) : previewQuery.data ? (
            <EmailPreviewContent preview={previewQuery.data as EmailTemplatePreview} />
          ) : null}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setPreviewTarget(null)}>Close</Button>
        </DialogActions>
      </Dialog>
    </Stack>
  );
}
