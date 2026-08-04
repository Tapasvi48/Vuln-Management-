import { useState } from "react";
import { Alert, Box, Grid, Stack, TextField } from "@mui/material";
import { DataGrid, GridColDef } from "@mui/x-data-grid";
import { useQuery } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import { AssetFilters, AssetSummary, listHosts } from "../api/client";
import { StatusBadge } from "../components/ui/Badges";
import { severityColor } from "../theme/theme";
import { COLOR } from "../theme/stitch";
import { AssetDetailDialog } from "../components/assets/AssetDetailDialog";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

export function AssetsPage() {
  const [filters, setFilters] = useState<AssetFilters>({});
  const [selectedHostId, setSelectedHostId] = useState<string | null>(null);

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["assets", filters],
    queryFn: () => listHosts(filters, 500, 0),
    refetchInterval: 15000,
  });

  const rows: (AssetSummary & { id: string })[] = data?.items ?? [];

  const columns: GridColDef<AssetSummary>[] = [
    { field: "host_fqdn", headerName: "Host FQDN", flex: 1, minWidth: 180 },
    { field: "host_ip", headerName: "Host IP", width: 140 },
    { field: "netbios_name", headerName: "NetBIOS", width: 140 },
    { field: "node_type", headerName: "Node Type", width: 130 },
    { field: "owner", headerName: "Owner", width: 160 },
    { field: "lob", headerName: "LOB", width: 130 },
    {
      field: "severity_counts",
      headerName: "Vulnerabilities",
      flex: 1,
      minWidth: 220,
      sortable: false,
      renderCell: (params) => {
        const counts = params.value as { key: string; count: number }[];
        const sorted = [...counts].sort(
          (a, b) => SEVERITY_ORDER.indexOf(a.key) - SEVERITY_ORDER.indexOf(b.key)
        );
        return (
          <Stack direction="row" spacing={0.5}>
            {sorted.map((c) => (
              <StatusBadge
                key={c.key}
                label={`${c.key}: ${c.count}`}
                color={severityColor[c.key] ?? COLOR.outline}
              />
            ))}
          </Stack>
        );
      },
    },
  ];

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Assets"
        description={
          data
            ? `${data.total.toLocaleString()} hosts — click one to see everything affecting it.`
            : "Reverse view of vulnerabilities, by asset."
        }
      />
      {isError && (
        <Alert severity="error">Failed to load assets: {(error as Error).message}</Alert>
      )}

      <Grid container spacing={1.5}>
        <Grid item xs={12} sm={4} md={3}>
          <TextField
            fullWidth
            size="small"
            label="Node Type"
            value={filters.node_type ?? ""}
            onChange={(e) =>
              setFilters((f) => ({ ...f, node_type: e.target.value || undefined }))
            }
          />
        </Grid>
        <Grid item xs={12} sm={4} md={3}>
          <TextField
            fullWidth
            size="small"
            label="Owner"
            value={filters.owner ?? ""}
            onChange={(e) => setFilters((f) => ({ ...f, owner: e.target.value || undefined }))}
          />
        </Grid>
        <Grid item xs={12} sm={4} md={3}>
          <TextField
            fullWidth
            size="small"
            label="LOB"
            value={filters.lob ?? ""}
            onChange={(e) => setFilters((f) => ({ ...f, lob: e.target.value || undefined }))}
          />
        </Grid>
        <Grid item xs={12} sm={12} md={3}>
          <TextField
            fullWidth
            size="small"
            label="Search host IP/FQDN/NetBIOS"
            value={filters.search ?? ""}
            onChange={(e) => setFilters((f) => ({ ...f, search: e.target.value || undefined }))}
          />
        </Grid>
      </Grid>

      <Box sx={{ height: 640, width: "100%" }}>
        <DataGrid
          rows={rows}
          columns={columns}
          loading={isLoading}
          disableRowSelectionOnClick
          onRowClick={(params) => setSelectedHostId(params.id as string)}
          sx={{ "& .MuiDataGrid-row": { cursor: "pointer" } }}
          initialState={{ pagination: { paginationModel: { pageSize: 25 } } }}
          pageSizeOptions={[25, 50, 100]}
        />
      </Box>

      <AssetDetailDialog hostId={selectedHostId} onClose={() => setSelectedHostId(null)} />
    </Stack>
  );
}
