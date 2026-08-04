import { useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  Dialog,
  DialogContent,
  DialogTitle,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableRow,
  Typography,
} from "@mui/material";
import { DataGrid, GridColDef } from "@mui/x-data-grid";
import { useQuery } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import { Finding, listFindings } from "../api/client";
import { badgeInk } from "../theme/stitch";
import { severityColor } from "../theme/theme";

function RawFieldsDialog({
  finding,
  onClose,
}: {
  finding: Finding | null;
  onClose: () => void;
}) {
  const sourceColumns =
    (finding?.raw_row?.source_columns as Record<string, unknown> | undefined) ?? {};
  const entries = Object.entries(sourceColumns);

  return (
    <Dialog open={finding !== null} onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{finding?.vulnerability_name ?? "Raw fields"}</DialogTitle>
      <DialogContent>
        {entries.length === 0 && (
          <Typography variant="body2" color="text.secondary">
            No additional scanner fields captured for this finding.
          </Typography>
        )}
        {entries.length > 0 && (
          <Table size="small">
            <TableBody>
              {entries.map(([key, value]) => (
                <TableRow key={key}>
                  <TableCell sx={{ fontWeight: 600, whiteSpace: "nowrap" }}>{key}</TableCell>
                  <TableCell sx={{ wordBreak: "break-word" }}>{String(value ?? "")}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </DialogContent>
    </Dialog>
  );
}

export function FindingsPage() {
  const [rawFieldsFinding, setRawFieldsFinding] = useState<Finding | null>(null);

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["findings"],
    queryFn: () => listFindings(500, 0),
    refetchInterval: 5000,
  });

  const columns: GridColDef<Finding>[] = [
    { field: "vulnerability_name", headerName: "Vulnerability", flex: 2, minWidth: 240 },
    {
      field: "normalized_severity",
      headerName: "Severity",
      width: 120,
      renderCell: (params) => (
        <Chip
          label={params.value}
          size="small"
          sx={{
            bgcolor: severityColor[params.value as string] ?? "#5c6470",
            color: badgeInk(severityColor[params.value as string] ?? "#5c6470"),
            textTransform: "capitalize",
            fontWeight: 600,
          }}
        />
      ),
    },
    { field: "host_ip", headerName: "Host IP", width: 140 },
    { field: "host_fqdn", headerName: "Host FQDN", width: 180 },
    { field: "mac_address", headerName: "MAC Address", width: 140 },
    {
      field: "family",
      headerName: "Family",
      width: 140,
      valueGetter: (_value, row) => row.raw_row?.plugin_family ?? "",
    },
    {
      field: "stig_severity",
      headerName: "STIG Severity",
      width: 130,
      valueGetter: (_value, row) =>
        (row.raw_row?.source_columns as Record<string, unknown> | undefined)?.[
          "STIG Severity"
        ] ?? "",
    },
    {
      field: "repository",
      headerName: "Repository",
      width: 140,
      valueGetter: (_value, row) =>
        (row.raw_row?.source_columns as Record<string, unknown> | undefined)?.["Repository"] ??
        "",
    },
    { field: "cvss_v3_score", headerName: "CVSS v3", width: 100 },
    { field: "vpr_score", headerName: "VPR", width: 90 },
    {
      field: "exploit_available",
      headerName: "Exploit?",
      width: 100,
      renderCell: (params) =>
        params.value === null || params.value === undefined ? "" : params.value ? "Yes" : "No",
    },
    { field: "primary_cve", headerName: "CVE", width: 140 },
    { field: "oem_vendor", headerName: "OEM", width: 140 },
    { field: "software_product", headerName: "Product", width: 160 },
    { field: "software_version", headerName: "Version", width: 120 },
    {
      field: "raw_fields",
      headerName: "",
      width: 100,
      sortable: false,
      filterable: false,
      renderCell: (params) => (
        <Button size="small" onClick={() => setRawFieldsFinding(params.row)}>
          Raw
        </Button>
      ),
    },
  ];

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Findings"
        meta={data ? <Chip size="small" label={data.total.toLocaleString()} /> : undefined}
        description="Every raw scanner row, before deduplication into vulnerability groups."
      />
      {isError && (
        <Alert severity="error">Failed to load findings: {(error as Error).message}</Alert>
      )}
      <Box sx={{ height: 640, width: "100%" }}>
        <DataGrid
          rows={data?.items ?? []}
          columns={columns}
          loading={isLoading}
          disableRowSelectionOnClick
          initialState={{
            pagination: { paginationModel: { pageSize: 25 } },
          }}
          pageSizeOptions={[25, 50, 100]}
        />
      </Box>
      <RawFieldsDialog finding={rawFieldsFinding} onClose={() => setRawFieldsFinding(null)} />
    </Stack>
  );
}
