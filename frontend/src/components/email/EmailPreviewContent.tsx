import { Box, Stack } from "@mui/material";
import { EmailTemplatePreview } from "../../api/client";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

function severityText(buckets: { key: string; count: number }[]): string {
  const ordered = [...buckets].sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.key) - SEVERITY_ORDER.indexOf(b.key) ||
      a.key.localeCompare(b.key)
  );
  return ordered.map((b) => `${b.count} ${b.key}`).join(" · ");
}

function RecipientList({
  title,
  recipients,
}: {
  title: string;
  recipients: EmailTemplatePreview["to_recipients"];
}) {
  if (recipients.length === 0) return null;
  return (
    <Box>
      <span className="cap" style={{ display: "block", marginBottom: 6 }}>
        {title}
      </span>
      {recipients.map((r) => (
        <Box key={r.id} sx={{ display: "flex", gap: 1, fontSize: 13, alignItems: "baseline" }}>
          <span>{r.name}</span>
          <span className="mono muted" style={{ fontSize: 12 }}>
            {r.email}
          </span>
          {r.lob_name && (
            <span className="muted" style={{ marginLeft: "auto", fontSize: 12 }}>
              {r.lob_name}
            </span>
          )}
        </Box>
      ))}
    </Box>
  );
}

/**
 * Renders an email-template preview: the scope summary, the actual rendered subject and HTML
 * body (in a fully sandboxed iframe), and the To/Cc recipients the digest would reach. Shared
 * by the edit dialog's inline preview and the list page's standalone "Preview" dialog.
 */
export function EmailPreviewContent({ preview }: { preview: EmailTemplatePreview }) {
  return (
    <Stack spacing={1.5}>
      <Box sx={{ display: "flex", gap: 2, flexWrap: "wrap", alignItems: "center" }}>
        <span className="chip chip-out">
          {preview.group_count} of {preview.total_count} groups
        </span>
        {preview.severity_breakdown.length > 0 && (
          <span className="chip c-resource">{severityText(preview.severity_breakdown)}</span>
        )}
      </Box>

      <Box>
        <span className="cap" style={{ display: "block", marginBottom: 4 }}>
          Subject
        </span>
        <div style={{ fontSize: 14, fontWeight: 600 }}>{preview.rendered_subject}</div>
      </Box>

      <iframe
        title="Rendered email"
        sandbox=""
        srcDoc={preview.rendered_html}
        style={{
          width: "100%",
          height: 420,
          border: "1px solid var(--line)",
          borderRadius: "var(--r-md)",
          background: "#fff",
        }}
      />

      <RecipientList title="To" recipients={preview.to_recipients} />
      <RecipientList title="Cc" recipients={preview.cc_recipients} />
      {preview.to_recipients.length === 0 && (
        <p className="hint" style={{ margin: 0 }}>
          No To recipients set — add a contact to the To field to send this digest.
        </p>
      )}
    </Stack>
  );
}
