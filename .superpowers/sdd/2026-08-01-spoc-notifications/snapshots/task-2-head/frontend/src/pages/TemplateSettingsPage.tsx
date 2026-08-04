import { useState } from "react";
import {
  Alert,
  Box,
  Button,
  Checkbox,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  IconButton,
  LinearProgress,
  MenuItem,
  Paper,
  Select,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from "@mui/material";
import DeleteIcon from "@mui/icons-material/Delete";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import {
  VulnFieldDefinition,
  createTemplateField,
  deleteTemplateField,
  listTemplateFields,
  updateTemplateField,
} from "../api/client";

const FIELD_TYPES = ["text", "select", "multiselect", "number", "date"];

// node_type/owner are read from the inventory column-mapping picker (which only lists
// fields that exist in this table), so deleting them removes the ability to set them from a
// new inventory upload. lob/status/solution_status are effectively decorative here - their
// dropdown options are hardcoded in the frontend/backend regardless of this table.
const LOAD_BEARING_SYSTEM_FIELDS = new Set(["node_type", "owner"]);

function OptionsEditor({
  options,
  onChange,
}: {
  options: string[];
  onChange: (options: string[]) => void;
}) {
  const [text, setText] = useState(options.join(", "));

  return (
    <TextField
      size="small"
      fullWidth
      value={text}
      placeholder="comma, separated, options"
      onChange={(e) => setText(e.target.value)}
      onBlur={() =>
        onChange(
          text
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean)
        )
      }
    />
  );
}

function FieldRow({ field }: { field: VulnFieldDefinition }) {
  const queryClient = useQueryClient();
  const [label, setLabel] = useState(field.label);
  const [confirmOpen, setConfirmOpen] = useState(false);

  const updateMutation = useMutation({
    mutationFn: (patch: Partial<VulnFieldDefinition>) => updateTemplateField(field.id, patch),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["template-fields"] }),
  });

  const deleteMutation = useMutation({
    mutationFn: () => deleteTemplateField(field.id),
    onSuccess: () => {
      setConfirmOpen(false);
      queryClient.invalidateQueries({ queryKey: ["template-fields"] });
    },
  });

  const isLoadBearing = LOAD_BEARING_SYSTEM_FIELDS.has(field.field_key);

  return (
    <TableRow>
      <TableCell>
        <code>{field.field_key}</code>
      </TableCell>
      <TableCell>
        <TextField
          size="small"
          value={label}
          onChange={(e) => setLabel(e.target.value)}
          onBlur={() => label !== field.label && updateMutation.mutate({ label })}
        />
      </TableCell>
      <TableCell>{field.field_type}</TableCell>
      <TableCell sx={{ minWidth: 220 }}>
        {(field.field_type === "select" || field.field_type === "multiselect") && (
          <OptionsEditor
            options={field.options}
            onChange={(options) => updateMutation.mutate({ options })}
          />
        )}
      </TableCell>
      <TableCell align="center">
        <Checkbox
          checked={field.is_required}
          onChange={(e) => updateMutation.mutate({ is_required: e.target.checked })}
        />
      </TableCell>
      <TableCell align="center">{field.is_system ? "System" : "Custom"}</TableCell>
      <TableCell align="right">
        <IconButton
          size="small"
          disabled={deleteMutation.isPending}
          onClick={() => (field.is_system ? setConfirmOpen(true) : deleteMutation.mutate())}
        >
          <DeleteIcon fontSize="small" />
        </IconButton>
      </TableCell>

      <Dialog open={confirmOpen} onClose={() => setConfirmOpen(false)}>
        <DialogTitle>Delete system field "{field.label}"?</DialogTitle>
        <DialogContent>
          <DialogContentText>
            {isLoadBearing
              ? `This field is currently read by the inventory upload mapping screen. Deleting it means new inventory imports will no longer be able to set ${field.label.toLowerCase()} per host. This does not affect existing data.`
              : `This field's dropdown options are hardcoded elsewhere in the app, so deleting it here is mostly cosmetic - it just removes it from this list.`}{" "}
            This cannot be undone.
          </DialogContentText>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setConfirmOpen(false)}>Cancel</Button>
          <Button
            color="error"
            variant="contained"
            disabled={deleteMutation.isPending}
            onClick={() => deleteMutation.mutate()}
          >
            Delete
          </Button>
        </DialogActions>
      </Dialog>
    </TableRow>
  );
}

function AddFieldForm() {
  const queryClient = useQueryClient();
  const [fieldKey, setFieldKey] = useState("");
  const [label, setLabel] = useState("");
  const [fieldType, setFieldType] = useState("text");
  const [error, setError] = useState<string | null>(null);

  const createMutation = useMutation({
    mutationFn: () => createTemplateField({ field_key: fieldKey, label, field_type: fieldType }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["template-fields"] });
      setFieldKey("");
      setLabel("");
      setFieldType("text");
      setError(null);
    },
    onError: (e: unknown) => {
      const message =
        (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail ??
        "Failed to create field";
      setError(message);
    },
  });

  return (
    <Box sx={{ mt: 3 }}>
      <Typography variant="h3" component="h3" sx={{ mb: 1.5 }}>
        Add Custom Field
      </Typography>
      {error && (
        <Alert severity="error" sx={{ mb: 1.5 }}>
          {error}
        </Alert>
      )}
      <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
        <TextField
          size="small"
          label="Field key"
          value={fieldKey}
          onChange={(e) => setFieldKey(e.target.value)}
        />
        <TextField
          size="small"
          label="Label"
          value={label}
          onChange={(e) => setLabel(e.target.value)}
        />
        <Select
          size="small"
          value={fieldType}
          onChange={(e) => setFieldType(e.target.value)}
          inputProps={{ "aria-label": "Field type" }}
        >
          {FIELD_TYPES.map((t) => (
            <MenuItem key={t} value={t}>
              {t}
            </MenuItem>
          ))}
        </Select>
        <Button
          variant="contained"
          disabled={!fieldKey || !label || createMutation.isPending}
          onClick={() => createMutation.mutate()}
        >
          Add Field
        </Button>
      </Stack>
    </Box>
  );
}

export function TemplateSettingsPage() {
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["template-fields"],
    queryFn: listTemplateFields,
  });

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Template Fields"
        description="The fields an inventory import can map onto a host asset. Node type, LOB, owner, status, and solution status are system fields - their key/type can't be changed, but they can be deleted (with a warning) like any other field."
      />
      {isError && (
        <Alert severity="error">Failed to load fields: {(error as Error).message}</Alert>
      )}
      <Paper variant="outlined" sx={{ p: 3 }}>
        {isLoading && <LinearProgress aria-label="Loading template fields" sx={{ mb: 2 }} />}
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>Key</TableCell>
              <TableCell>Label</TableCell>
              <TableCell>Type</TableCell>
              <TableCell>Options</TableCell>
              <TableCell align="center">Required</TableCell>
              <TableCell align="center">Kind</TableCell>
              <TableCell align="right">Delete</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {!isLoading && (data?.length ?? 0) === 0 && (
              <TableRow>
                <TableCell colSpan={7} sx={{ py: 5, textAlign: "center" }}>
                  <Typography variant="body2" color="text.secondary">
                    No fields defined.
                  </Typography>
                </TableCell>
              </TableRow>
            )}
            {!isLoading && data?.map((field) => <FieldRow key={field.id} field={field} />)}
          </TableBody>
        </Table>
        <AddFieldForm />
      </Paper>
    </Stack>
  );
}
