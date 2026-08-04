import { useEffect, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Checkbox,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  FormControlLabel,
  Paper,
  Stack,
  Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import {
  getDedupFields,
  listTemplateFields,
  rebuildGroups,
  updateDedupFields,
} from "../api/client";

interface FieldOption {
  key: string;
  label: string;
  isCustom: boolean;
}

/**
 * "Unified" - what raw findings collapse into one vulnerability group.
 *
 * Every group's identity is: vulnerability_name :: <each selected field>. The first line
 * is fixed; the rest are a pick-list over built-in scan/inventory fields plus every custom
 * field defined in Template Fields. The UI shows a live preview of the resulting key and
 * only persists via the explicit save + rebuild action, because changing this set
 * collapses/expands every group and discards manually-set solution status.
 */
export function UnifiedPage() {
  const queryClient = useQueryClient();
  const [fields, setFields] = useState<string[]>([]);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [rebuildMessage, setRebuildMessage] = useState<string | null>(null);

  const dedupFieldsQuery = useQuery({ queryKey: ["dedup-fields"], queryFn: getDedupFields });
  const templateFieldsQuery = useQuery({
    queryKey: ["template-fields"],
    queryFn: listTemplateFields,
  });

  const builtins: FieldOption[] = [
    { key: "node_type", label: "Node Type", isCustom: false },
    { key: "oem_vendor", label: "OEM Vendor", isCustom: false },
    { key: "software_product", label: "Software Product", isCustom: false },
  ];
  const custom: FieldOption[] = ((templateFieldsQuery.data ?? []) as {
    field_key: string;
    label: string;
    is_system: boolean;
  }[])
    .filter((f) => !f.is_system)
    .map((f) => ({ key: f.field_key, label: f.label, isCustom: true }));

  useEffect(() => {
    if (dedupFieldsQuery.data) setFields(dedupFieldsQuery.data);
  }, [dedupFieldsQuery.data]);

  const saveMutation = useMutation({
    mutationFn: async () => {
      await updateDedupFields(fields);
    },
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["dedup-fields"] }),
  });

  const rebuildMutation = useMutation({
    mutationFn: rebuildGroups,
    onSuccess: (result) => {
      setConfirmOpen(false);
      setRebuildMessage(`Rebuilt groups for ${result.touched_dedup_keys} vulnerability key(s).`);
      queryClient.invalidateQueries({ queryKey: ["vulnerabilities"] });
      queryClient.invalidateQueries({ queryKey: ["dashboard-summary"] });
    },
  });

  const toggle = (key: string) => {
    setFields((f) => (f.includes(key) ? f.filter((k) => k !== key) : [...f, key]));
    setRebuildMessage(null);
  };

  const keyPreview = ["vulnerability_name", ...fields].join(" :: ");

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Unified"
        description="What raw findings are deduplicated into one vulnerability group. Vulnerability name is always part of the identity; everything else below is your pick. Changing these fields only affects newly ingested scans until you rebuild."
      />

      <Paper variant="outlined" sx={{ p: 3 }}>
        <Stack spacing={2.5}>
          <Stack direction="row" spacing={2} alignItems="center" flexWrap="wrap" useFlexGap>
            <Typography variant="body2" color="text.secondary">
              Every group is identified by
            </Typography>
            <code
              style={{
                fontFamily: "var(--font-mono, ui-monospace, SFMono-Regular, Menlo, monospace)",
                fontSize: 12.5,
                padding: "4px 10px",
                borderRadius: 6,
                background: "var(--surface-2, rgba(148,163,184,0.08))",
                border: "1px solid var(--line, rgba(148,163,184,0.18))",
                color: "#cbd5e1",
                whiteSpace: "nowrap",
                overflow: "hidden",
                textOverflow: "ellipsis",
                maxWidth: "100%",
              }}
            >
              {keyPreview}
            </code>
            {fields.length > 0 && (
              <Chip
                label={`${fields.length} added`}
                size="small"
                onDelete={() => setFields([])}
              />
            )}
          </Stack>

          <Box>
            <Typography variant="subtitle2" sx={{ mb: 1 }}>
              Built-in fields
            </Typography>
            <Box
              sx={{
                display: "grid",
                gridTemplateColumns: { xs: "1fr", sm: "repeat(3, 1fr)" },
                gap: 1,
              }}
            >
              {builtins.map((opt) => (
                <FormControlLabel
                  key={opt.key}
                  control={
                    <Checkbox
                      size="small"
                      checked={fields.includes(opt.key)}
                      onChange={() => toggle(opt.key)}
                    />
                  }
                  label={<Typography variant="body2">{opt.label}</Typography>}
                />
              ))}
            </Box>
          </Box>

          <Box>
            <Typography variant="subtitle2" sx={{ mb: 1 }}>
              Custom template fields
            </Typography>
            {custom.length === 0 ? (
              <Typography variant="body2" color="text.secondary">
                No custom fields yet — define them in Template Fields and they appear here.
              </Typography>
            ) : (
              <Box
                sx={{
                  display: "grid",
                  gridTemplateColumns: { xs: "1fr", sm: "repeat(3, 1fr)" },
                  gap: 1,
                }}
              >
                {custom.map((opt) => (
                  <FormControlLabel
                    key={opt.key}
                    control={
                      <Checkbox
                        size="small"
                        checked={fields.includes(opt.key)}
                        onChange={() => toggle(opt.key)}
                      />
                    }
                    label={<Typography variant="body2">{opt.label}</Typography>}
                  />
                ))}
              </Box>
            )}
          </Box>

          <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
            {saveMutation.isSuccess && (
              <Typography variant="body2" color="success.main">
                Dedup fields saved.
              </Typography>
            )}
            {saveMutation.isError && (
              <Typography variant="body2" color="error.main">
                {(saveMutation.error as Error).message}
              </Typography>
            )}
            <Box sx={{ flex: 1 }} />
            <Button variant="outlined" onClick={() => saveMutation.mutate()} disabled={saveMutation.isPending}>
              Save fields
            </Button>
            <Button
              variant="contained"
              color="warning"
              disabled={rebuildMutation.isPending}
              onClick={() => setConfirmOpen(true)}
            >
              {rebuildMutation.isPending ? "Rebuilding…" : "Rebuild groups"}
            </Button>
          </Stack>

          {rebuildMessage && <Alert severity="success">{rebuildMessage}</Alert>}
          {rebuildMutation.isError && (
            <Alert severity="error">{(rebuildMutation.error as Error).message}</Alert>
          )}
        </Stack>
      </Paper>

      <Dialog open={confirmOpen} onClose={() => setConfirmOpen(false)}>
        <DialogTitle>Rebuild all vulnerability groups?</DialogTitle>
        <DialogContent>
          <DialogContentText>
            This rebuilds every Line of Business's vulnerability groups using the saved dedup
            fields. Manual solution status edits on existing groups will be lost. This cannot
            be undone.
          </DialogContentText>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setConfirmOpen(false)}>Cancel</Button>
          <Button
            color="warning"
            variant="contained"
            disabled={rebuildMutation.isPending}
            onClick={() => rebuildMutation.mutate()}
          >
            Rebuild
          </Button>
        </DialogActions>
      </Dialog>
    </Stack>
  );
}
