import { useEffect, useState } from "react";
import {
  Alert,
  Button,
  Checkbox,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  FormControlLabel,
  FormGroup,
  Stack,
  Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import { SaveRow, SettingsPanel } from "../components/settings/SettingsPanel";
import {
  getDedupFields,
  listTemplateFields,
  rebuildGroups,
  updateDedupFields,
} from "../api/client";

const BUILTIN_DEDUP_FIELD_OPTIONS: { key: string; label: string }[] = [
  { key: "node_type", label: "Node Type" },
  { key: "oem_vendor", label: "OEM Vendor" },
  { key: "software_product", label: "Software Product" },
];

function GroupingPanel() {
  const queryClient = useQueryClient();
  const [fields, setFields] = useState<string[]>([]);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [rebuildMessage, setRebuildMessage] = useState<string | null>(null);

  const dedupFieldsQuery = useQuery({ queryKey: ["dedup-fields"], queryFn: getDedupFields });
  const templateFieldsQuery = useQuery({
    queryKey: ["template-fields"],
    queryFn: listTemplateFields,
  });

  // Custom (non-system) template fields can also drive the dedup identity - they're read
  // from HostAsset.custom_fields (set by inventory match) the same way node_type is.
  const dedupFieldOptions = [
    ...BUILTIN_DEDUP_FIELD_OPTIONS,
    ...(templateFieldsQuery.data ?? [])
      .filter((f) => !f.is_system)
      .map((f) => ({ key: f.field_key, label: f.label })),
  ];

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
      queryClient.invalidateQueries({ queryKey: ["vulnerability-groups"] });
      queryClient.invalidateQueries({ queryKey: ["dashboard-summary"] });
    },
  });

  const toggle = (key: string) => {
    setFields((f) => (f.includes(key) ? f.filter((k) => k !== key) : [...f, key]));
  };

  return (
    <SettingsPanel
      title="Dedup identity fields"
      description="Vulnerability name is always part of the dedup identity. Choose which additional fields also identify a distinct vulnerability group - built-in fields, or any custom field defined in Template Fields. When an enabled field is blank for a host (e.g. Node Type before an inventory match), that host is automatically kept in its own group instead of merging with other hosts sharing the blank value."
      actions={
        <Stack spacing={2}>
          <SaveRow
            mutation={saveMutation}
            successMessage="Dedup fields saved."
            extra={
              <Button
                variant="outlined"
                color="warning"
                disabled={rebuildMutation.isPending}
                onClick={() => setConfirmOpen(true)}
              >
                Rebuild groups
              </Button>
            }
          />
          {rebuildMessage && <Alert severity="success">{rebuildMessage}</Alert>}
          {rebuildMutation.isError && (
            <Alert severity="error">{(rebuildMutation.error as Error).message}</Alert>
          )}
        </Stack>
      }
    >
      {/* Custom template fields can run to 40+ entries; columns keep the list scannable
          instead of a single very long strip. */}
      <FormGroup
        sx={{
          display: "grid",
          gridTemplateColumns: { xs: "1fr", sm: "repeat(2, 1fr)", md: "repeat(3, 1fr)" },
          columnGap: 2,
        }}
      >
        {dedupFieldOptions.map((opt) => (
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
      </FormGroup>

      <Dialog open={confirmOpen} onClose={() => setConfirmOpen(false)}>
        <DialogTitle>Rebuild all vulnerability groups?</DialogTitle>
        <DialogContent>
          <DialogContentText>
            This rebuilds every Line of Business's vulnerability groups using the saved dedup
            fields. Manual status and solution status edits on existing groups will be lost.
            This cannot be undone.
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
    </SettingsPanel>
  );
}

export function GroupingSettingsPage() {
  return (
    <Stack spacing={3} sx={{ maxWidth: 1000 }}>
      <PageHeader
        title="Grouping"
        description="How raw findings are deduplicated into vulnerability groups. Changing the identity fields only affects newly ingested scans until you rebuild."
      />
      <GroupingPanel />
    </Stack>
  );
}
