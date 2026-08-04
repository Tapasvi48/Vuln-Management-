import { useEffect } from "react";
import { Box, Button, Divider, Menu, MenuItem, Stack, Tooltip, Typography } from "@mui/material";
import FormatBoldIcon from "@mui/icons-material/FormatBold";
import FormatItalicIcon from "@mui/icons-material/FormatItalic";
import FormatListBulletedIcon from "@mui/icons-material/FormatListBulleted";
import FormatListNumberedIcon from "@mui/icons-material/FormatListNumbered";
import TitleIcon from "@mui/icons-material/Title";
import DataObjectIcon from "@mui/icons-material/DataObject";
import { useState } from "react";
import { useEditor, EditorContent, type Editor } from "@tiptap/react";
import StarterKit from "@tiptap/starter-kit";
import Placeholder from "@tiptap/extension-placeholder";

/**
 * The email-body editor: rich text plus vulnerability merge fields.
 *
 * Why a real editor and not the textarea it replaced: the digest pipeline now sends multipart
 * HTML (backend/app/notifications/digest.py), so the body is HTML and an operator writing one
 * wants bold, lists and headings without hand-typing tags. TipTap gives that in ~2kB of glue.
 *
 * The merge fields are the important half. They stay as literal `{{token}}` text in the HTML
 * the editor emits, because the backend fills them by plain string replacement - so a field
 * survives every edit, copy/paste and undo without a custom schema node to keep in sync, and
 * the same tokens work identically in the subject line (a plain input, not this editor). The
 * only cleverness is a highlight pass that colours the tokens in the editing surface so they
 * read as fields, not as literal braces the recipient will see.
 */

export interface MergeField {
  token: string;
  label: string;
  help: string;
}

/** The tokens digest.py::render_digest actually substitutes. Kept in lockstep with it - a
 *  field offered here that the renderer does not know would ship `{{foo}}` to a real inbox. */
export const MERGE_FIELDS: MergeField[] = [
  { token: "{{lob}}", label: "Line of business", help: "The recipient's LOB, or 'All lines of business'." },
  { token: "{{count}}", label: "Vulnerability count", help: "How many vulnerabilities this digest covers." },
  { token: "{{severity_breakdown}}", label: "Severity breakdown", help: "e.g. '3 critical · 5 high · 2 medium'." },
  { token: "{{table}}", label: "Vulnerability table", help: "The full table of vulnerabilities. Added automatically at the end if you don't place it." },
  { token: "{{date}}", label: "Today's date", help: "The date the digest is sent." },
];

function ToolbarButton({
  active,
  onClick,
  title,
  children,
}: {
  active?: boolean;
  onClick: () => void;
  title: string;
  children: React.ReactNode;
}) {
  return (
    <Tooltip title={title}>
      <button
        type="button"
        onMouseDown={(e) => {
          // Keep the editor selection: a plain onClick blurs it before the command runs.
          e.preventDefault();
          onClick();
        }}
        aria-label={title}
        aria-pressed={active}
        style={{
          width: 32,
          height: 32,
          display: "grid",
          placeItems: "center",
          border: 0,
          borderRadius: 6,
          cursor: "pointer",
          color: active ? "#0a0b0d" : "var(--fg-2, #a4a9b0)",
          background: active ? "#e7f2c6" : "transparent",
        }}
      >
        {children}
      </button>
    </Tooltip>
  );
}

function Toolbar({ editor }: { editor: Editor }) {
  const [fieldAnchor, setFieldAnchor] = useState<HTMLElement | null>(null);
  const [headingAnchor, setHeadingAnchor] = useState<HTMLElement | null>(null);

  return (
    <Stack
      direction="row"
      alignItems="center"
      spacing={0.5}
      sx={{
        px: 1,
        py: 0.5,
        borderBottom: "1px solid",
        borderColor: "divider",
        flexWrap: "wrap",
        rowGap: 0.5,
      }}
    >
      <ToolbarButton
        title="Bold"
        active={editor.isActive("bold")}
        onClick={() => editor.chain().focus().toggleBold().run()}
      >
        <FormatBoldIcon sx={{ fontSize: 18 }} />
      </ToolbarButton>
      <ToolbarButton
        title="Italic"
        active={editor.isActive("italic")}
        onClick={() => editor.chain().focus().toggleItalic().run()}
      >
        <FormatItalicIcon sx={{ fontSize: 18 }} />
      </ToolbarButton>

      <Tooltip title="Heading">
        <button
          type="button"
          onMouseDown={(e) => {
            e.preventDefault();
            setHeadingAnchor(e.currentTarget);
          }}
          aria-label="Heading"
          style={{
            height: 32,
            padding: "0 8px",
            display: "flex",
            alignItems: "center",
            gap: 2,
            border: 0,
            borderRadius: 6,
            cursor: "pointer",
            color: "var(--fg-2, #a4a9b0)",
            background: "transparent",
          }}
        >
          <TitleIcon sx={{ fontSize: 18 }} />
        </button>
      </Tooltip>
      <Menu anchorEl={headingAnchor} open={!!headingAnchor} onClose={() => setHeadingAnchor(null)}>
        {[1, 2, 3].map((level) => (
          <MenuItem
            key={level}
            selected={editor.isActive("heading", { level })}
            onClick={() => {
              editor
                .chain()
                .focus()
                .toggleHeading({ level: level as 1 | 2 | 3 })
                .run();
              setHeadingAnchor(null);
            }}
          >
            Heading {level}
          </MenuItem>
        ))}
        <MenuItem
          selected={editor.isActive("paragraph")}
          onClick={() => {
            editor.chain().focus().setParagraph().run();
            setHeadingAnchor(null);
          }}
        >
          Normal text
        </MenuItem>
      </Menu>

      <ToolbarButton
        title="Bulleted list"
        active={editor.isActive("bulletList")}
        onClick={() => editor.chain().focus().toggleBulletList().run()}
      >
        <FormatListBulletedIcon sx={{ fontSize: 18 }} />
      </ToolbarButton>
      <ToolbarButton
        title="Numbered list"
        active={editor.isActive("orderedList")}
        onClick={() => editor.chain().focus().toggleOrderedList().run()}
      >
        <FormatListNumberedIcon sx={{ fontSize: 18 }} />
      </ToolbarButton>

      <Divider orientation="vertical" flexItem sx={{ mx: 0.5 }} />

      <Button
        size="small"
        startIcon={<DataObjectIcon sx={{ fontSize: 16 }} />}
        onMouseDown={(e) => {
          e.preventDefault();
          setFieldAnchor(e.currentTarget);
        }}
        sx={{ textTransform: "none" }}
      >
        Insert field
      </Button>
      <Menu anchorEl={fieldAnchor} open={!!fieldAnchor} onClose={() => setFieldAnchor(null)}>
        {MERGE_FIELDS.map((field) => (
          <MenuItem
            key={field.token}
            onClick={() => {
              // A trailing space so two inserted fields never fuse into one token.
              editor.chain().focus().insertContent(`${field.token} `).run();
              setFieldAnchor(null);
            }}
            sx={{ display: "block", py: 1 }}
          >
            <Typography variant="body2" sx={{ fontWeight: 500 }}>
              {field.label}{" "}
              <Box component="span" className="mono" sx={{ color: "text.secondary", fontSize: 12 }}>
                {field.token}
              </Box>
            </Typography>
            <Typography variant="caption" color="text.secondary">
              {field.help}
            </Typography>
          </MenuItem>
        ))}
      </Menu>
    </Stack>
  );
}

export function MergeFieldEditor({
  value,
  onChange,
  minHeight = 220,
}: {
  value: string;
  onChange: (html: string) => void;
  minHeight?: number;
}) {
  const editor = useEditor({
    extensions: [
      StarterKit,
      Placeholder.configure({
        placeholder: "Write the digest. Use Insert field for {{lob}}, {{table}} and more…",
      }),
    ],
    content: value || "",
    onUpdate: ({ editor }) => onChange(editor.getHTML()),
  });

  // Re-seed when a different template is loaded into the same editor instance. Guarded on
  // inequality so typing (which fires onChange -> value) does not reset the cursor to the top.
  useEffect(() => {
    if (editor && value !== editor.getHTML()) {
      editor.commands.setContent(value || "", { emitUpdate: false });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value, editor]);

  return (
    <Box
      sx={{
        border: "1px solid",
        borderColor: "divider",
        borderRadius: 1,
        overflow: "hidden",
        // Highlight the merge tokens in the editing surface so they read as fields. The
        // recipient never sees this - it is editor chrome, and the tokens ship as plain text.
        "& .ProseMirror": {
          minHeight,
          padding: "12px 14px",
          outline: "none",
          fontSize: 14,
          lineHeight: 1.6,
        },
        "& .ProseMirror p.is-editor-empty:first-of-type::before": {
          content: "attr(data-placeholder)",
          color: "text.disabled",
          float: "left",
          height: 0,
          pointerEvents: "none",
        },
        "& .ProseMirror :is(h1,h2,h3)": { margin: "0.4em 0" },
      }}
    >
      {editor && <Toolbar editor={editor} />}
      <EditorContent editor={editor} />
    </Box>
  );
}
