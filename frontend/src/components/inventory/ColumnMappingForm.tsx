import { useMemo, useState } from "react";
import {
  Alert,
  Box,
  Button,
  FormControl,
  InputLabel,
  MenuItem,
  Paper,
  Select,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Typography,
} from "@mui/material";
import { useQuery } from "@tanstack/react-query";
import {
  ColumnMapping,
  InventoryUpload,
  listTemplateFields,
} from "../../api/client";

const HOST_ID_FIELDS: { value: ColumnMapping["host_id_field"]; label: string }[] = [
  { value: "fqdn", label: "Hostname / FQDN" },
  { value: "ip", label: "IP address" },
  { value: "netbios", label: "NetBIOS name" },
];

// lob comes from the workspace; status/solution_status are workflow state, not inventory.
const EXCLUDED_FIELD_KEYS = new Set(["lob", "status", "solution_status"]);

const NONE = "__none__";

export function ColumnMappingForm({
  upload,
  onApply,
  isApplying,
}: {
  upload: InventoryUpload;
  onApply: (mapping: ColumnMapping) => void;
  isApplying: boolean;
}) {
  const columns = upload.detected_columns;
  const templateFieldsQuery = useQuery({
    queryKey: ["template-fields"],
    queryFn: listTemplateFields,
  });

  // Only inventory-sourced fields are mappable. Scan fields carry values parsed out of the
  // scanner export (CVSS scores, plugin output), so offering an inventory column for them
  // would let the two sources silently overwrite each other. Legacy fields stay mappable so
  // an existing inventory layout keeps working until its fields are retired deliberately.
  //
  // `owner` is the exception among workflow fields: the inventory matcher writes it onto the
  // host alongside node_type (_HOST_COLUMN_FIELDS in app/ingestion/inventory_matcher.py), and
  // it is the only route by which a LOB ever gets a contact. Excluding it left every import
  // ownerless and every LOB reading "No contact".
  const mappableFields = useMemo(
    () =>
      (templateFieldsQuery.data ?? []).filter(
        (f) =>
          !EXCLUDED_FIELD_KEYS.has(f.field_key) &&
          f.source !== "scan" &&
          (f.source !== "workflow" || f.field_key === "owner")
      ),
    [templateFieldsQuery.data]
  );

  // Seeded from the mapping already applied to this import, so reopening the form to change
  // one field does not silently blank out the other six on Apply.
  const applied = upload.column_mapping ?? {};
  const [hostIdColumn, setHostIdColumn] = useState<string>(
    applied.host_id_column ?? columns[0] ?? ""
  );
  const [hostIdField, setHostIdField] = useState<ColumnMapping["host_id_field"]>(
    applied.host_id_field ?? "fqdn"
  );
  const [fieldMap, setFieldMap] = useState<Record<string, string>>(
    () => ({ ...(applied.field_map ?? {}) })
  );

  const setFieldColumn = (fieldKey: string, column: string) =>
    setFieldMap((prev) => {
      const next = { ...prev };
      if (column === NONE) delete next[fieldKey];
      else next[fieldKey] = column;
      return next;
    });

  const submit = () =>
    onApply({
      host_id_column: hostIdColumn,
      host_id_field: hostIdField,
      field_map: fieldMap,
    });

  return (
    <Box>
      <Typography variant="h3" sx={{ mb: 1 }}>
        Map columns
      </Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        Choose which column identifies the host, how it matches the scanned hosts, and which
        columns fill each template field.
      </Typography>

      <Stack direction={{ xs: "column", sm: "row" }} spacing={2} sx={{ mb: 3 }}>
        <FormControl size="small" sx={{ minWidth: 220 }}>
          <InputLabel>Host identifier column</InputLabel>
          <Select
            label="Host identifier column"
            value={hostIdColumn}
            onChange={(e) => setHostIdColumn(e.target.value)}
          >
            {columns.map((col) => (
              <MenuItem key={col} value={col}>
                {col}
              </MenuItem>
            ))}
          </Select>
        </FormControl>
        <FormControl size="small" sx={{ minWidth: 220 }}>
          <InputLabel>Matches host field</InputLabel>
          <Select
            label="Matches host field"
            value={hostIdField}
            onChange={(e) =>
              setHostIdField(e.target.value as ColumnMapping["host_id_field"])
            }
          >
            {HOST_ID_FIELDS.map((f) => (
              <MenuItem key={f.value} value={f.value}>
                {f.label}
              </MenuItem>
            ))}
          </Select>
        </FormControl>
      </Stack>

      <Typography variant="h3" sx={{ mb: 1 }}>
        Template fields
      </Typography>
      <Paper variant="outlined" sx={{ mb: 3 }}>
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>Template field</TableCell>
              <TableCell>Inventory column</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {mappableFields.map((field) => (
              <TableRow key={field.field_key}>
                <TableCell>
                  {field.label}
                  {field.is_required && <span style={{ color: "#b3261e" }}> *</span>}
                </TableCell>
                <TableCell>
                  <FormControl size="small" sx={{ minWidth: 220 }}>
                    <Select
                      value={fieldMap[field.field_key] ?? NONE}
                      onChange={(e) => setFieldColumn(field.field_key, e.target.value)}
                    >
                      <MenuItem value={NONE}>
                        <em>Not mapped</em>
                      </MenuItem>
                      {columns.map((col) => (
                        <MenuItem key={col} value={col}>
                          {col}
                        </MenuItem>
                      ))}
                    </Select>
                  </FormControl>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Paper>

      {upload.sample_rows.length > 0 && (
        <>
          <Typography variant="h3" sx={{ mb: 1 }}>
            Sample rows
          </Typography>
          <Paper variant="outlined" sx={{ mb: 3, overflowX: "auto" }}>
            <Table size="small">
              <TableHead>
                <TableRow>
                  {columns.map((col) => (
                    <TableCell key={col}>{col}</TableCell>
                  ))}
                </TableRow>
              </TableHead>
              <TableBody>
                {upload.sample_rows.map((row, idx) => (
                  <TableRow key={idx}>
                    {columns.map((col) => (
                      <TableCell key={col}>{row[col] ?? ""}</TableCell>
                    ))}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Paper>
        </>
      )}

      {!hostIdColumn && (
        <Alert severity="warning" sx={{ mb: 2 }}>
          Pick a host identifier column to continue.
        </Alert>
      )}

      <Button
        variant="contained"
        disabled={!hostIdColumn || isApplying}
        onClick={submit}
      >
        {isApplying ? "Matching…" : "Apply mapping & match"}
      </Button>
    </Box>
  );
}
