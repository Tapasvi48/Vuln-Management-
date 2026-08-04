import { ReactNode, useMemo, useRef, useState } from "react";
import {
  Alert,
  Box,
  Breadcrumbs,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  IconButton,
  Link,
  Paper,
  Stack,
  Tab,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Tabs,
  Typography,
} from "@mui/material";
import DeleteIcon from "@mui/icons-material/Delete";
import DnsOutlinedIcon from "@mui/icons-material/DnsOutlined";
import BugReportOutlinedIcon from "@mui/icons-material/BugReportOutlined";
import CategoryOutlinedIcon from "@mui/icons-material/CategoryOutlined";
import FileUploadOutlinedIcon from "@mui/icons-material/FileUploadOutlined";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate, useParams } from "react-router-dom";
import { PageHeader } from "../components/layout/PageHeader";
import {
  AssetSummary,
  ColumnMapping,
  Finding,
  InventoryImport,
  InventoryUpload,
  VulnFieldDefinition,
  UniqueVulnerability,
  applyInventoryMapping,
  deleteInventory,
  deleteScan,
  getDashboardSummary,
  getLob,
  listFindings,
  listHosts,
  listInventory,
  listInventoryRecords,
  listScans,
  listTemplateFields,
  listUnmatchedScanHosts,
  listUniqueVulnerabilities,
  uploadInventory,
  uploadScan,
} from "../api/client";
import { badgeInk } from "../theme/stitch";
import { severityColor } from "../theme/theme";
import { COLOR } from "../theme/stitch";
import { ColumnMappingForm } from "../components/inventory/ColumnMappingForm";
import { LobBreakdown } from "../components/lob/LobBreakdown";
import { AssetDetailDialog } from "../components/assets/AssetDetailDialog";
import { DataTablePanel } from "../components/tables/DataTablePanel";
import { SelectFilterDef, useTableFilters } from "../components/tables/useTableFilters";
import {
  DEDUP_DEFAULT_VISIBLE,
  INVENTORY_DEFAULT_VISIBLE,
  PRIORITIZED_DEFAULT_VISIBLE,
  RAW_DEFAULT_VISIBLE,
  buildFindingColumns,
  buildGroupColumns,
  buildHostColumns,
} from "../components/tables/templateColumns";

// Pipeline states are tonal, not hued: in-flight is the mid neutral, done is the darkest
// ink, and only a genuine failure is allowed to be red.
const SCAN_STATUS_COLOR: Record<string, string> = {
  pending: COLOR.outline,
  parsing: COLOR.surfaceTint,
  normalizing: COLOR.surfaceTint,
  deduping: COLOR.surfaceTint,
  prioritizing: COLOR.surfaceTint,
  complete: COLOR.primaryContainer,
  failed: COLOR.error,
};

const INV_STATUS_COLOR: Record<string, string> = {
  awaiting_mapping: COLOR.onSecondaryContainer,
  matching: COLOR.surfaceTint,
  complete: COLOR.primaryContainer,
  failed: COLOR.error,
};

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
const PRIORITY_ORDER = ["p1", "p2", "p3", "p4", "critical", "high", "medium", "low"];

/** Every tabular tab reads its columns off this. */
function useTemplateFields(): VulnFieldDefinition[] {
  const { data } = useQuery({ queryKey: ["template-fields"], queryFn: listTemplateFields });
  return data ?? [];
}

function ConfirmDeleteDialog({
  open,
  title,
  description,
  onCancel,
  onConfirm,
  pending,
}: {
  open: boolean;
  title: string;
  description: string;
  onCancel: () => void;
  onConfirm: () => void;
  pending: boolean;
}) {
  return (
    <Dialog open={open} onClose={onCancel}>
      <DialogTitle>{title}</DialogTitle>
      <DialogContent>
        <DialogContentText>{description}</DialogContentText>
      </DialogContent>
      <DialogActions>
        <Button onClick={onCancel}>Cancel</Button>
        <Button color="error" variant="contained" disabled={pending} onClick={onConfirm}>
          Delete
        </Button>
      </DialogActions>
    </Dialog>
  );
}

/** Section heading + optional action inside a tab. One treatment for all of them. */
function TabSection({
  title,
  count,
  action,
  children,
}: {
  title: string;
  count?: number;
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <Box component="section">
      <Stack
        direction="row"
        alignItems="center"
        justifyContent="space-between"
        spacing={2}
        sx={{ mb: 1.5 }}
      >
        <Stack direction="row" spacing={1} alignItems="baseline">
          <Typography variant="h3" component="h3">
            {title}
          </Typography>
          {count !== undefined && (
            <Typography variant="body2" color="text.secondary">
              {count.toLocaleString()}
            </Typography>
          )}
        </Stack>
        {action}
      </Stack>
      {children}
    </Box>
  );
}

function EmptyRow({ colSpan, children }: { colSpan: number; children: ReactNode }) {
  return (
    <TableRow>
      <TableCell colSpan={colSpan} sx={{ py: 4, textAlign: "center", color: "text.secondary" }}>
        {children}
      </TableCell>
    </TableRow>
  );
}

// ---------------------------------------------------------------------------
// Scan tab
// ---------------------------------------------------------------------------

function ScanTab({ lobId }: { lobId: string }) {
  const inputRef = useRef<HTMLInputElement>(null);
  const queryClient = useQueryClient();
  const [deleteTarget, setDeleteTarget] = useState<{ id: string; filename: string } | null>(
    null
  );
  const scansQuery = useQuery({
    queryKey: ["scans", lobId],
    queryFn: () => listScans(lobId),
    refetchInterval: 3000,
  });
  const uploadMutation = useMutation({
    mutationFn: (file: File) => uploadScan(file, lobId),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["scans", lobId] }),
  });
  const deleteMutation = useMutation({
    mutationFn: (id: string) => deleteScan(id),
    onSuccess: () => {
      setDeleteTarget(null);
      queryClient.invalidateQueries({ queryKey: ["scans", lobId] });
      queryClient.invalidateQueries({ queryKey: ["vulnerabilities"] });
      queryClient.invalidateQueries({ queryKey: ["dashboard-summary"] });
    },
  });

  const scans = scansQuery.data ?? [];

  return (
    <Stack spacing={3}>
      <input
        ref={inputRef}
        type="file"
        accept=".nessus,.csv"
        hidden
        onChange={(e) => {
          const file = e.target.files?.[0];
          if (file) uploadMutation.mutate(file);
        }}
      />
      {uploadMutation.isError && (
        <Alert severity="error">{(uploadMutation.error as Error).message}</Alert>
      )}

      <TabSection
        title="Scans"
        count={scans.length}
        action={
          <Button variant="contained" size="small" onClick={() => inputRef.current?.click()}>
            Upload scan (.nessus / .csv)
          </Button>
        }
      >
        <Paper variant="outlined" sx={{ overflowX: "auto" }}>
          <Table size="small" stickyHeader>
            <TableHead>
              <TableRow>
                <TableCell>Filename</TableCell>
                <TableCell>Status</TableCell>
                <TableCell align="right">Findings</TableCell>
                <TableCell>Uploaded</TableCell>
                <TableCell>Error</TableCell>
                <TableCell align="right">Delete</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {scans.length === 0 && (
                <EmptyRow colSpan={6}>
                  {scansQuery.isLoading
                    ? "Loading…"
                    : "No scans uploaded to this LOB yet. Upload a .nessus or .csv export to get started."}
                </EmptyRow>
              )}
              {scans.map((scan) => (
                <TableRow key={scan.id} hover>
                  <TableCell>{scan.filename}</TableCell>
                  <TableCell>
                    <Chip
                      label={scan.status}
                      size="small"
                      sx={{ bgcolor: SCAN_STATUS_COLOR[scan.status] ?? "#5c6470", color: badgeInk(SCAN_STATUS_COLOR[scan.status] ?? "#5c6470") }}
                    />
                    {scan.status === "prioritizing" && scan.groups_total ? (
                      <Typography variant="caption" sx={{ ml: 1 }} color="text.secondary">
                        {scan.groups_prioritized ?? 0}/{scan.groups_total}
                      </Typography>
                    ) : null}
                  </TableCell>
                  <TableCell align="right" className="numeric">
                    {scan.finding_count}
                  </TableCell>
                  <TableCell>{new Date(scan.uploaded_at).toLocaleString()}</TableCell>
                  <TableCell sx={{ color: "error.main" }}>{scan.error_message ?? ""}</TableCell>
                  <TableCell align="right">
                    <IconButton
                      size="small"
                      aria-label={`Delete ${scan.filename}`}
                      onClick={() => setDeleteTarget({ id: scan.id, filename: scan.filename })}
                    >
                      <DeleteIcon fontSize="small" />
                    </IconButton>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Paper>
      </TabSection>

      <ConfirmDeleteDialog
        open={deleteTarget !== null}
        title="Delete scan?"
        description={`This permanently deletes "${deleteTarget?.filename}" and all findings derived from it, then rebuilds this LOB's vulnerability groups. This cannot be undone.`}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && deleteMutation.mutate(deleteTarget.id)}
        pending={deleteMutation.isPending}
      />
    </Stack>
  );
}

// ---------------------------------------------------------------------------
// Inventory tab
// ---------------------------------------------------------------------------

/** The inventory tab's main surface: one row per classified host, columns across.
 *
 * This replaced the old stacked per-import record dump. The inventory's whole point is the
 * classification it stamps onto hosts, and that lives on host_asset (node_type/owner as
 * columns, everything else in custom_fields), so the host is the row and the inventory
 * template fields are the columns. */
function InventoryHostsTable({ lobName }: { lobName: string }) {
  const fields = useTemplateFields();
  const [selectedHostId, setSelectedHostId] = useState<string | null>(null);

  const { data, isLoading } = useQuery({
    queryKey: ["hosts", { lob: lobName }],
    queryFn: () => listHosts({ lob: lobName }, 500, 0),
    enabled: Boolean(lobName),
  });
  const rows = useMemo(() => data?.items ?? [], [data]);
  const columns = useMemo(() => buildHostColumns(fields), [fields]);

  const filterDefs = useMemo<SelectFilterDef<AssetSummary>[]>(
    () => [
      { key: "node_type", label: "Node Type", get: (h) => h.node_type },
      {
        key: "hardware_make_oem",
        label: "Hardware Make/OEM",
        get: (h) => h.custom_fields?.hardware_make_oem as string | undefined,
      },
      {
        key: "oem_application",
        label: "OEM (Application)",
        get: (h) => h.custom_fields?.oem_application as string | undefined,
      },
      {
        key: "domain_name",
        label: "Domain",
        get: (h) => h.custom_fields?.domain_name as string | undefined,
      },
      {
        key: "circle",
        label: "Circle",
        get: (h) => h.custom_fields?.circle as string | undefined,
      },
    ],
    []
  );

  const searchText = useMemo(
    () => (h: AssetSummary) =>
      [h.host_ip, h.host_fqdn, h.netbios_name, h.node_type, h.owner]
        .concat(Object.values(h.custom_fields ?? {}).map((v) => (v == null ? "" : String(v))))
        .filter(Boolean)
        .join(" "),
    []
  );

  const filters = useTableFilters(rows, filterDefs, searchText);

  return (
    <>
      <DataTablePanel<AssetSummary>
        storageKey="lob.inventory-hosts"
        description="Every host in this LOB with the classification the inventory match stamped onto it. Columns come from the inventory template fields — add one in Template Settings and it appears here. Click a row for the host's full detail."
        columns={columns}
        defaultVisible={INVENTORY_DEFAULT_VISIBLE}
        filters={filters}
        filterDefs={filterDefs}
        searchPlaceholder="Search hosts, node names, OEMs…"
        loading={isLoading}
        totalCount={rows.length}
        unitLabel="hosts"
        emptyMessage="No hosts in this LOB yet. Upload a scan, then map an inventory to classify them."
        // A host already has a richer detail view (with its vulnerabilities) than the
        // generic field drawer, so the row click opens that instead.
        onRowClick={(h) => setSelectedHostId(h.id)}
      />
      <AssetDetailDialog hostId={selectedHostId} onClose={() => setSelectedHostId(null)} />
    </>
  );
}

/** Inventory rows that claimed a host the scans never saw. The matched rows are already the
 *  "Classified hosts" table above, so only the leftovers need their own listing. */
function UnmatchedInventoryRows({ inventoryId, filename }: { inventoryId: string; filename: string }) {
  const { data, isLoading } = useQuery({
    queryKey: ["inventory-records", inventoryId, "unmatched"],
    queryFn: () => listInventoryRecords(inventoryId, false),
  });
  const records = data ?? [];
  if (isLoading || records.length === 0) return null;
  const columns = Object.keys(records[0].row);

  return (
    <TabSection title={`Unmatched inventory rows — ${filename}`} count={records.length}>
      <Alert severity="info" sx={{ mb: 1.5 }}>
        These inventory rows named a host that no scan in this LOB has reported, so no
        classification was applied.
      </Alert>
      <Paper variant="outlined" sx={{ overflowX: "auto", maxHeight: 360 }}>
        <Table size="small" stickyHeader>
          <TableHead>
            <TableRow>
              <TableCell sx={{ position: "sticky", left: 0, zIndex: 3 }}>Identifier</TableCell>
              {columns.map((col) => (
                <TableCell key={col} sx={{ whiteSpace: "nowrap" }}>
                  {col}
                </TableCell>
              ))}
            </TableRow>
          </TableHead>
          <TableBody>
            {records.map((rec) => (
              <TableRow key={rec.id} hover>
                <TableCell
                  sx={{
                    position: "sticky",
                    left: 0,
                    zIndex: 1,
                    bgcolor: "background.paper",
                    fontWeight: 500,
                  }}
                >
                  {rec.host_identifier ?? "—"}
                </TableCell>
                {columns.map((col) => (
                  <TableCell key={col} sx={{ whiteSpace: "nowrap" }}>
                    {rec.row[col] ?? "—"}
                  </TableCell>
                ))}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Paper>
    </TabSection>
  );
}

function UnmatchedScanHostsSection({ lobId }: { lobId: string }) {
  const [selectedHostId, setSelectedHostId] = useState<string | null>(null);
  const hostsQuery = useQuery({
    queryKey: ["unmatched-scan-hosts", lobId],
    queryFn: () => listUnmatchedScanHosts(lobId),
    refetchInterval: 10000,
  });
  const hosts = hostsQuery.data ?? [];
  if (hosts.length === 0) return null;

  return (
    <TabSection title="Scan hosts not in inventory" count={hosts.length}>
      <Alert severity="warning" sx={{ mb: 1.5 }}>
        These hosts showed up in this LOB's scans but were not matched by any inventory row —
        they have vulnerabilities, but no node type/owner from inventory.
      </Alert>
      <Paper variant="outlined" sx={{ overflowX: "auto", maxHeight: 360 }}>
        <Table size="small" stickyHeader>
          <TableHead>
            <TableRow>
              <TableCell>Host IP</TableCell>
              <TableCell>FQDN</TableCell>
              <TableCell>NetBIOS</TableCell>
              <TableCell>Vulnerabilities</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {hosts.map((h) => (
              <TableRow
                key={h.id}
                hover
                sx={{ cursor: "pointer" }}
                onClick={() => setSelectedHostId(h.id)}
              >
                <TableCell>{h.host_ip ?? "—"}</TableCell>
                <TableCell>{h.host_fqdn ?? "—"}</TableCell>
                <TableCell>{h.netbios_name ?? "—"}</TableCell>
                <TableCell>
                  <Stack direction="row" spacing={0.5}>
                    {[...h.severity_counts]
                      .sort(
                        (a, b) =>
                          SEVERITY_ORDER.indexOf(a.key) - SEVERITY_ORDER.indexOf(b.key)
                      )
                      .map((c) => (
                        <Chip
                          key={c.key}
                          label={`${c.key}: ${c.count}`}
                          size="small"
                          sx={{ bgcolor: severityColor[c.key] ?? "#5c6470", color: badgeInk(severityColor[c.key] ?? "#5c6470") }}
                        />
                      ))}
                  </Stack>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Paper>
      <AssetDetailDialog hostId={selectedHostId} onClose={() => setSelectedHostId(null)} />
    </TabSection>
  );
}

function InventoryTab({ lobId, lobName }: { lobId: string; lobName: string }) {
  const inputRef = useRef<HTMLInputElement>(null);
  const queryClient = useQueryClient();
  const [activeUpload, setActiveUpload] = useState<InventoryUpload | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<{ id: string; filename: string } | null>(
    null
  );

  const importsQuery = useQuery({
    queryKey: ["inventory", lobId],
    queryFn: () => listInventory(lobId),
    refetchInterval: 3000,
  });

  const uploadMutation = useMutation({
    mutationFn: (file: File) => uploadInventory(lobId, file),
    onSuccess: (upload) => {
      setActiveUpload(upload);
      queryClient.invalidateQueries({ queryKey: ["inventory", lobId] });
    },
  });

  const applyMutation = useMutation({
    mutationFn: (args: { id: string; mapping: ColumnMapping }) =>
      applyInventoryMapping(args.id, args.mapping),
    onSuccess: () => {
      setActiveUpload(null);
      queryClient.invalidateQueries({ queryKey: ["inventory", lobId] });
      queryClient.invalidateQueries({ queryKey: ["hosts"] });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => deleteInventory(id),
    onSuccess: () => {
      setDeleteTarget(null);
      queryClient.invalidateQueries({ queryKey: ["inventory", lobId] });
    },
  });

  const imports = importsQuery.data ?? [];

  return (
    <Stack spacing={4}>
      <input
        ref={inputRef}
        type="file"
        accept=".csv,.xlsx"
        hidden
        onChange={(e) => {
          const file = e.target.files?.[0];
          if (file) uploadMutation.mutate(file);
        }}
      />
      {uploadMutation.isError && (
        <Alert severity="error">{(uploadMutation.error as Error).message}</Alert>
      )}

      {activeUpload && (
        <Paper variant="outlined" sx={{ p: 2.5 }}>
          <Typography variant="h3" sx={{ mb: 0.5 }}>
            Map columns
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
            {activeUpload.filename} — {activeUpload.row_count} rows detected
          </Typography>
          {applyMutation.isError && (
            <Alert severity="error" sx={{ mb: 2 }}>
              {(applyMutation.error as Error).message}
            </Alert>
          )}
          <ColumnMappingForm
            upload={activeUpload}
            isApplying={applyMutation.isPending}
            onApply={(mapping) => applyMutation.mutate({ id: activeUpload.id, mapping })}
          />
        </Paper>
      )}

      <TabSection title="Classified hosts">
        <InventoryHostsTable lobName={lobName} />
      </TabSection>

      <TabSection
        title="Inventory imports"
        count={imports.length}
        action={
          <Button variant="contained" size="small" onClick={() => inputRef.current?.click()}>
            Upload inventory (.csv / .xlsx)
          </Button>
        }
      >
        <Paper variant="outlined" sx={{ overflowX: "auto" }}>
          <Table size="small" stickyHeader>
            <TableHead>
              <TableRow>
                <TableCell>Filename</TableCell>
                <TableCell>Status</TableCell>
                <TableCell align="right">Rows</TableCell>
                <TableCell align="right">Matched</TableCell>
                <TableCell align="right">Unmatched</TableCell>
                <TableCell align="right">Delete</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {imports.length === 0 && (
                <EmptyRow colSpan={6}>
                  {importsQuery.isLoading
                    ? "Loading…"
                    : "No inventory uploaded to this LOB yet."}
                </EmptyRow>
              )}
              {imports.map((imp: InventoryImport) => (
                <TableRow key={imp.id} hover>
                  <TableCell>{imp.filename}</TableCell>
                  <TableCell>
                    <Chip
                      label={imp.status.replace(/_/g, " ")}
                      size="small"
                      sx={{ bgcolor: INV_STATUS_COLOR[imp.status] ?? "#5c6470", color: badgeInk(INV_STATUS_COLOR[imp.status] ?? "#5c6470") }}
                    />
                  </TableCell>
                  <TableCell align="right" className="numeric">
                    {imp.row_count}
                  </TableCell>
                  <TableCell align="right" className="numeric">
                    {imp.matched_count}
                  </TableCell>
                  <TableCell align="right" className="numeric">
                    {imp.unmatched_count}
                  </TableCell>
                  <TableCell align="right">
                    <IconButton
                      size="small"
                      aria-label={`Delete ${imp.filename}`}
                      onClick={() => setDeleteTarget({ id: imp.id, filename: imp.filename })}
                    >
                      <DeleteIcon fontSize="small" />
                    </IconButton>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Paper>
      </TabSection>

      {imports
        .filter((imp: InventoryImport) => imp.status === "complete" && imp.unmatched_count > 0)
        .map((imp: InventoryImport) => (
          <UnmatchedInventoryRows key={imp.id} inventoryId={imp.id} filename={imp.filename} />
        ))}

      <UnmatchedScanHostsSection lobId={lobId} />

      <ConfirmDeleteDialog
        open={deleteTarget !== null}
        title="Delete inventory import?"
        description={`This permanently deletes "${deleteTarget?.filename}" and its match history. Node type/owner/custom fields already written onto hosts are NOT reverted. This cannot be undone.`}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && deleteMutation.mutate(deleteTarget.id)}
        pending={deleteMutation.isPending}
      />
    </Stack>
  );
}

// ---------------------------------------------------------------------------
// Stage 1: raw findings
// ---------------------------------------------------------------------------

function RawFindingsTab({ lobName }: { lobName: string }) {
  const fields = useTemplateFields();
  const { data, isLoading } = useQuery({
    queryKey: ["findings", lobName],
    queryFn: () => listFindings(500, 0, lobName),
    refetchInterval: 10000,
  });

  const rows = useMemo(() => data?.items ?? [], [data]);
  const columns = useMemo(() => buildFindingColumns(fields), [fields]);

  const filterDefs = useMemo<SelectFilterDef<Finding>[]>(
    () => [
      {
        key: "normalized_severity",
        label: "Severity",
        get: (f) => f.normalized_severity,
        order: SEVERITY_ORDER,
      },
      { key: "node_type", label: "Node Type", get: (f) => f.node_type },
      {
        key: "hardware_make_oem",
        label: "Hardware Make/OEM",
        get: (f) => f.host_custom_fields?.hardware_make_oem as string | undefined,
      },
      { key: "oem_vendor", label: "Software Vendor", get: (f) => f.oem_vendor },
      { key: "protocol", label: "Protocol", get: (f) => f.protocol },
      {
        key: "exploit_available",
        label: "Exploit?",
        get: (f) => (f.exploit_available == null ? null : f.exploit_available ? "yes" : "no"),
        order: ["yes", "no"],
      },
    ],
    []
  );

  const searchText = useMemo(
    () => (f: Finding) =>
      [
        f.plugin_name,
        f.vulnerability_name,
        f.host_ip,
        f.host_fqdn,
        f.plugin_id,
        f.cve_list?.join(" "),
        f.cpe,
        f.description,
        f.solution,
        f.plugin_output,
      ]
        .filter(Boolean)
        .join(" "),
    []
  );

  const filters = useTableFilters(rows, filterDefs, searchText);

  return (
    <DataTablePanel<Finding>
      storageKey="lob.raw-findings"
      description="One row per host + plugin, exactly as the scanner exported it. Columns are the scan template's 19 default fields plus the inventory classification of the host the finding hit. Click a row to read the full Plugin Output, Description and Steps to Remediate."
      columns={columns}
      defaultVisible={RAW_DEFAULT_VISIBLE}
      filters={filters}
      filterDefs={filterDefs}
      searchPlaceholder="Search plugin, host, CVE, description…"
      loading={isLoading}
      totalCount={rows.length}
      unitLabel="findings"
      detailTitle={(f) => f.plugin_name ?? f.vulnerability_name}
      emptyMessage="No findings in this LOB yet. Upload a scan on the Scan tab."
    />
  );
}

// ---------------------------------------------------------------------------
// Stages 2 & 3: deduplicated groups, before and after scoring
// ---------------------------------------------------------------------------

function useGroupTable(lobName: string, withScoring: boolean) {
  const fields = useTemplateFields();
  const { data, isLoading } = useQuery({
    queryKey: ["vulnerabilities", { lob: lobName }],
    queryFn: () => listUniqueVulnerabilities({ lob: lobName }, 500, 0),
    refetchInterval: 10000,
  });

  const rows = useMemo(() => data?.items ?? [], [data]);
  const columns = useMemo(() => buildGroupColumns(fields, withScoring), [fields, withScoring]);

  const filterDefs = useMemo<SelectFilterDef<UniqueVulnerability>[]>(() => {
    const defs: SelectFilterDef<UniqueVulnerability>[] = [
      {
        key: "max_severity",
        label: "Severity",
        get: (g) => g.max_severity,
        order: SEVERITY_ORDER,
      },
      { key: "node_type", label: "Node Type", get: (g) => g.node_type },
      {
        key: "hardware_make_oem",
        label: "Hardware Make/OEM",
        get: (g) => g.custom_fields?.hardware_make_oem as string | undefined,
      },
      {
        key: "oem_application",
        label: "OEM (Application)",
        get: (g) => g.custom_fields?.oem_application as string | undefined,
      },
      { key: "owner", label: "Owner", get: (g) => g.owner },
      {
        key: "solution_status",
        label: "Solution Status",
        get: (g) => g.solution_status?.replace(/_/g, " "),
      },
    ];
    if (withScoring) {
      defs.splice(1, 0, {
        key: "priority_bucket",
        label: "Priority",
        get: (g) => g.priority_bucket,
        order: PRIORITY_ORDER,
      });
    }
    return defs;
  }, [withScoring]);

  const searchText = useMemo(
    () => (g: UniqueVulnerability) =>
      [
        g.vulnerability_name,
        g.node_type,
        g.oem_vendor,
        g.software_product,
        g.owner,
        g.cve_list?.join(" "),
        ...Object.values(g.custom_fields ?? {}).map((v) => (v == null ? "" : String(v))),
      ]
        .filter(Boolean)
        .join(" "),
    []
  );

  const filters = useTableFilters(rows, filterDefs, searchText);
  return { rows, columns, filterDefs, filters, isLoading };
}

function DeduplicatedTab({ lobName }: { lobName: string }) {
  const { rows, columns, filterDefs, filters, isLoading } = useGroupTable(lobName, false);
  return (
    <DataTablePanel<UniqueVulnerability>
      storageKey="lob.deduplicated"
      description="Deduplicated on node type + vulnerability name + OEM. Each row rolls up all matching host findings in this LOB, carrying the inventory classification of those hosts — before AI/feed prioritization."
      columns={columns}
      defaultVisible={DEDUP_DEFAULT_VISIBLE}
      filters={filters}
      filterDefs={filterDefs}
      searchPlaceholder="Search vulnerability, node type, OEM…"
      loading={isLoading}
      totalCount={rows.length}
      unitLabel="groups"
      detailTitle={(g) => g.vulnerability_name}
      emptyMessage="No deduplicated groups in this LOB yet. Groups are built after a scan is ingested and the inventory is mapped."
    />
  );
}

function PrioritizedTab({ lobName }: { lobName: string }) {
  const { rows, columns, filterDefs, filters, isLoading } = useGroupTable(lobName, true);
  return (
    <DataTablePanel<UniqueVulnerability>
      storageKey="lob.prioritized"
      description="The deduplicated groups after prioritization — bucket, its source (SOP / AI / heuristic), and the exploitation signals (KEV, VulnCheck, public exploit, GreyNoise, EPSS/CVSS, AI-suspected)."
      columns={columns}
      defaultVisible={PRIORITIZED_DEFAULT_VISIBLE}
      filters={filters}
      filterDefs={filterDefs}
      searchPlaceholder="Search vulnerability, node type, owner…"
      loading={isLoading}
      totalCount={rows.length}
      unitLabel="groups"
      detailTitle={(g) => g.vulnerability_name}
      emptyMessage="Nothing prioritized in this LOB yet. Groups stay unscored until a batch is run from the Prioritization Test page."
    />
  );
}

// ---------------------------------------------------------------------------

export function LobWorkspacePage() {
  const { lobId = "" } = useParams();
  const navigate = useNavigate();
  const [tab, setTab] = useState(0);

  const lobQuery = useQuery({
    queryKey: ["lob", lobId],
    queryFn: () => getLob(lobId),
    enabled: Boolean(lobId),
  });
  // The template drives every tab's columns, so load it once for the whole workspace.
  useQuery({ queryKey: ["template-fields"], queryFn: listTemplateFields });

  const lobName = lobQuery.data?.name ?? "";

  // The three counts under the title - the same numbers the dashboard reports, scoped to
  // this LOB, so a reader never has to reconcile two different totals.
  const summaryQuery = useQuery({
    queryKey: ["dashboard-summary", lobName],
    queryFn: () => getDashboardSummary(lobName),
    enabled: Boolean(lobName),
  });
  const hostsQuery = useQuery({
    queryKey: ["lob-host-count", lobName],
    queryFn: () => listHosts({ lob: lobName }, 1, 0),
    enabled: Boolean(lobName),
  });

  const stats = [
    { icon: <DnsOutlinedIcon sx={{ fontSize: 14 }} />, value: hostsQuery.data?.total, unit: "hosts" },
    {
      icon: <BugReportOutlinedIcon sx={{ fontSize: 14 }} />,
      value: summaryQuery.data?.total_raw_findings,
      unit: "raw findings",
    },
    {
      icon: <CategoryOutlinedIcon sx={{ fontSize: 14 }} />,
      value: summaryQuery.data?.total_groups,
      unit: "groups",
    },
  ];

  return (
    <Stack spacing={3}>
      <Box>
        <Breadcrumbs sx={{ mb: 1 }} aria-label="Breadcrumb">
          <Link
            component="button"
            underline="hover"
            color="inherit"
            variant="body2"
            onClick={() => navigate("/lobs")}
          >
            Lines of Business
          </Link>
          <Typography variant="body2" color="text.primary">
            {lobName || "…"}
          </Typography>
        </Breadcrumbs>

        <PageHeader
          title={lobName || "Loading…"}
          description={
            <Stack
              direction="row"
              alignItems="center"
              flexWrap="wrap"
              useFlexGap
              spacing={1.5}
              className="mono"
              sx={{ color: "text.secondary" }}
            >
              {stats.map((stat, index) => (
                <Stack key={stat.unit} direction="row" alignItems="center" spacing={1.5}>
                  {index > 0 && <Box sx={{ color: "divider" }}>|</Box>}
                  <Stack direction="row" alignItems="center" spacing={0.5}>
                    {stat.icon}
                    <span>
                      {stat.value == null ? "—" : stat.value.toLocaleString()} {stat.unit}
                    </span>
                  </Stack>
                </Stack>
              ))}
            </Stack>
          }
          actions={
            <Button
              variant="outlined"
              startIcon={<FileUploadOutlinedIcon sx={{ fontSize: 16 }} />}
              onClick={() => setTab(0)}
            >
              Upload Scan
            </Button>
          }
        />

        <Tabs
          value={tab}
          onChange={(_, v) => setTab(v)}
          variant="scrollable"
          aria-label="Workspace sections"
          sx={{ mt: 2, borderBottom: 1, borderColor: "divider" }}
        >
          <Tab label="Scan" />
          <Tab label="Inventory" />
          <Tab label="Raw (matched)" />
          <Tab label="Deduplicated" />
          <Tab label="Prioritized" />
          <Tab label="Status by field" />
        </Tabs>
      </Box>

      {tab === 0 && <ScanTab lobId={lobId} />}
      {tab === 1 && <InventoryTab lobId={lobId} lobName={lobName} />}
      {tab === 2 && lobName && <RawFindingsTab lobName={lobName} />}
      {tab === 3 && lobName && <DeduplicatedTab lobName={lobName} />}
      {tab === 4 && lobName && <PrioritizedTab lobName={lobName} />}
      {tab === 5 && lobName && <LobBreakdown lobName={lobName} />}
    </Stack>
  );
}
