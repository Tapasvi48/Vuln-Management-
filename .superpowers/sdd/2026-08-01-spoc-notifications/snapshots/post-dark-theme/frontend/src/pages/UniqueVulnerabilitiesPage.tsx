import { useEffect, useRef, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  Dialog,
  DialogContent,
  DialogTitle,
  Divider,
  FormControl,
  InputAdornment,
  InputLabel,
  OutlinedInput,
  Link,
  MenuItem,
  Paper,
  Select,
  Stack,
  Typography,
} from "@mui/material";
import { DataGrid, GridColDef } from "@mui/x-data-grid";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useSearchParams } from "react-router-dom";
import FilterListIcon from "@mui/icons-material/FilterList";
import { PageHeader } from "../components/layout/PageHeader";
import {
  FilterChip,
  MetaTag,
  PriorityBadge,
  RiskScore,
  SeverityBadge,
  SolutionStatusBadge,
} from "../components/ui/Badges";
import {
  PriorityPreview,
  SOLUTION_STATUS_OPTIONS,
  UniqueVulnerability,
  UniqueVulnerabilityFilters,
  getDedupFields,
  getReprioritizeStatus,
  getUniqueVulnerability,
  listTemplateFields,
  listUniqueVulnerabilities,
  previewPriority,
  reprioritizeAll,
  reprioritizeBatch,
  stopPrioritization,
  updateUniqueVulnerability,
} from "../api/client";

// Built-in dedup fields read straight off the group; anything else is a custom template
// field, read from group.custom_fields - see app/settings_store.py::get_valid_dedup_fields.
const BUILTIN_DEDUP_FIELD_KEYS = new Set(["node_type", "oem_vendor", "software_product"]);
import { FIELD_PROVENANCE_HELP } from "../components/charts/fieldProvenance";
import { PrioritySourceCell } from "../components/tables/cells";
import { tagLabel } from "../theme/tagLabels";

// priority_source values, labeled to make clear which are live lookups vs. the model's own
// training knowledge (vs. an admin-authored SOP rule, vs. the no-AI deterministic fallback).
const PRIORITY_SOURCE_LABEL: Record<string, string> = {
  sop: "SOP rule",
  public_exploit: "public exploit feed",
  ai_reasoning: "AI reasoning (from training knowledge)",
  heuristic: "heuristic fallback (no AI)",
};

function sourceLabel(source: string): string {
  return PRIORITY_SOURCE_LABEL[source] ?? source.replace(/_/g, " ");
}

/**
 * A filter dropdown that reads as its own label when nothing is chosen ("Severity"), the
 * way the reference screen's filter bar does - no floating label eating a row of height.
 */
function FilterSelect({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: string;
  options: string[];
  onChange: (value: string | undefined) => void;
}) {
  return (
    <Select
      value={value}
      displayEmpty
      onChange={(event) => onChange(event.target.value || undefined)}
      inputProps={{ "aria-label": label }}
      renderValue={(selected) =>
        selected ? (
          (selected as string).replace(/_/g, " ")
        ) : (
          <Typography component="span" variant="body2" color="text.secondary">
            {label}
          </Typography>
        )
      }
      sx={{ height: 32, minWidth: 132 }}
    >
      <MenuItem value="">All</MenuItem>
      {options.map((option) => (
        <MenuItem key={option} value={option}>
          {option.replace(/_/g, " ")}
        </MenuItem>
      ))}
    </Select>
  );
}

function PreviewPanel({ preview }: { preview: PriorityPreview }) {
  return (
    <Box
      sx={{
        p: 1.5,
        border: "1px dashed",
        borderColor: "warning.main",
        borderRadius: 1,
        bgcolor: "action.hover",
      }}
    >
      <Typography variant="caption" color="warning.main" sx={{ fontWeight: 600 }}>
        PREVIEW - not saved
      </Typography>
      <Stack direction="row" spacing={1} flexWrap="wrap" alignItems="center" sx={{ mt: 0.5, mb: 1 }}>
        <PriorityBadge value={preview.priority_bucket} />
        <Chip label={`source: ${sourceLabel(preview.priority_source)}`} size="small" variant="outlined" />
        {preview.exploit_sources.map((source) => (
          <Chip
            key={source}
            label={`exploit: ${source.replace(/_/g, " ")}`}
            size="small"
            color="warning"
            variant="outlined"
          />
        ))}
      </Stack>
      <Typography variant="body2">{preview.priority_rationale}</Typography>
    </Box>
  );
}

function GroupDetailDialog({
  groupId,
  onClose,
}: {
  groupId: string | null;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();

  const { data: group, isLoading } = useQuery({
    queryKey: ["vulnerability-group", groupId],
    queryFn: () => getUniqueVulnerability(groupId as string),
    enabled: groupId !== null,
  });

  const updateMutation = useMutation({
    mutationFn: (patch: { solution_status: string }) =>
      updateUniqueVulnerability(groupId as string, patch),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["vulnerabilities"] });
      queryClient.invalidateQueries({ queryKey: ["vulnerability-group", groupId] });
      queryClient.invalidateQueries({ queryKey: ["dashboard-summary"] });
    },
  });

  const previewMutation = useMutation({
    mutationFn: () => previewPriority(groupId as string),
  });

  // Discard any preview from a previously-opened group so switching groups doesn't show a
  // stale response.
  useEffect(() => {
    previewMutation.reset();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [groupId]);

  return (
      <Dialog open={groupId !== null} onClose={onClose} maxWidth="sm" fullWidth>
        <DialogTitle>{group?.vulnerability_name ?? "Vulnerability"}</DialogTitle>
        <DialogContent>
          {isLoading && <Typography variant="body2">Loading...</Typography>}
          {group && (
            <Stack spacing={2} sx={{ mt: 1 }}>
              <Stack direction="row" spacing={1} flexWrap="wrap" alignItems="center">
                <SeverityBadge value={group.max_severity} />
                {group.priority_bucket && <PriorityBadge value={group.priority_bucket} />}
                {group.priority_source && group.priority_source !== "unscored" && (
                  <Chip
                    label={`source: ${sourceLabel(group.priority_source)}`}
                    size="small"
                    variant="outlined"
                  />
                )}
                {group.exploit_sources.map((source) => (
                  <Chip
                    key={source}
                    label={`exploit: ${source.replace(/_/g, " ")}`}
                    size="small"
                    color="warning"
                    variant="outlined"
                  />
                ))}
                {group.tags.map((tag) => (
                  <Chip key={tag} label={tagLabel(tag)} size="small" variant="outlined" />
                ))}
              </Stack>

              <Typography variant="body2" color="text.secondary">
                {group.node_type} - {group.lob} - {group.host_count} host(s)
              </Typography>

              {group.priority_rationale && (
                <Typography variant="body2">{group.priority_rationale}</Typography>
              )}

              <Box>
                <Button
                  size="small"
                  variant="outlined"
                  disabled={previewMutation.isPending}
                  onClick={() => previewMutation.mutate()}
                >
                  {previewMutation.isPending ? "Asking Ollama…" : "Preview AI response"}
                </Button>
              </Box>

              {previewMutation.isError && (
                <Alert severity="error">
                  {(previewMutation.error as Error).message}
                </Alert>
              )}

              {previewMutation.data && (
                <PreviewPanel preview={previewMutation.data} />
              )}

              {Object.keys(group.exploit_links).length > 0 && (
                <Stack spacing={0.5}>
                  <Typography variant="caption" color="text.secondary">
                    References
                  </Typography>
                  {Object.entries(group.exploit_links).map(([source, urls]) =>
                    urls.map((url) => (
                      <Typography key={url} variant="body2">
                        <Link href={url} target="_blank" rel="noopener noreferrer">
                          {source.replace(/_/g, " ")}: {url}
                        </Link>
                      </Typography>
                    ))
                  )}
                </Stack>
              )}

              <Divider />

              <FormControl fullWidth size="small">
                <InputLabel>Solution Status</InputLabel>
                <Select
                  label="Solution Status"
                  value={group.solution_status}
                  onChange={(e) => updateMutation.mutate({ solution_status: e.target.value })}
                >
                  {SOLUTION_STATUS_OPTIONS.map((opt) => (
                    <MenuItem key={opt.value} value={opt.value}>
                      {opt.label}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>

              <Divider />

              <Typography variant="h3">Affected Hosts</Typography>
              <Stack spacing={0.5}>
                {group.hosts.map((h) => (
                  <Typography key={h.id} variant="body2">
                    {h.host_fqdn ?? h.host_ip ?? h.netbios_name ?? "unknown"}
                  </Typography>
                ))}
              </Stack>
            </Stack>
          )}
        </DialogContent>
      </Dialog>
  );
}

export function UniqueVulnerabilitiesPage() {
  const queryClient = useQueryClient();
  const [searchParams] = useSearchParams();
  const [filters, setFilters] = useState<UniqueVulnerabilityFilters>({
    search: searchParams.get("search") ?? undefined,
  });
  const [selectedGroupId, setSelectedGroupId] = useState<string | null>(null);

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["vulnerabilities", filters],
    queryFn: () => listUniqueVulnerabilities(filters, 500, 0),
    refetchInterval: 10000,
  });

  const reprioritizeStatusQuery = useQuery({
    queryKey: ["reprioritize-status"],
    queryFn: getReprioritizeStatus,
    refetchInterval: (query) => (query.state.data?.status === "running" ? 2000 : 15000),
  });
  const isReprioritizing = reprioritizeStatusQuery.data?.status === "running";

  const reprioritizeMutation = useMutation({
    mutationFn: reprioritizeAll,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["reprioritize-status"] }),
  });

  const stopMutation = useMutation({
    mutationFn: stopPrioritization,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["reprioritize-status"] }),
  });

  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const reprioritizeSelectedMutation = useMutation({
    mutationFn: () => reprioritizeBatch(selectedIds),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["vulnerabilities"] });
      setSelectedIds([]);
    },
  });

  // Once a run finishes, refresh the grid so updated priorities/remarks show up.
  const prevReprioritizeStatus = useRef(reprioritizeStatusQuery.data?.status);
  useEffect(() => {
    const status = reprioritizeStatusQuery.data?.status;
    if (prevReprioritizeStatus.current === "running" && status !== "running") {
      queryClient.invalidateQueries({ queryKey: ["vulnerabilities"] });
    }
    prevReprioritizeStatus.current = status;
  }, [reprioritizeStatusQuery.data?.status, queryClient]);

  const dedupFieldsQuery = useQuery({ queryKey: ["dedup-fields"], queryFn: getDedupFields });
  const templateFieldsQuery = useQuery({
    queryKey: ["template-fields"],
    queryFn: listTemplateFields,
  });
  const templateFieldLabels = Object.fromEntries(
    (templateFieldsQuery.data ?? []).map((f) => [f.field_key, f.label])
  );

  // One column per currently-configured dedup field, right after Vulnerability - shows
  // exactly what's driving each group's identity. Built-ins read the column directly;
  // custom fields read group.custom_fields. node_type is excluded here since it already has
  // its own always-present column further down (it's a core display field, not just a dedup
  // detail, and every group has a node_type regardless of whether it's an active dedup key).
  //
  // There is deliberately NO host FQDN column here: a vulnerability group spans every host
  // that shares its dedup key, so any single FQDN would be a lie. Per-host FQDNs live in the
  // group detail dialog ("Affected Hosts") and on the Assets/LOB views.
  const BUILTIN_LABELS: Record<string, string> = {
    // OEM is an inventory-sourced template field, not something read out of the scan - the
    // header says so, and the tooltip (column `description`) spells it out.
    oem_vendor: "OEM (from inventory)",
    software_product: "Software Product",
  };
  const dedupFieldColumns: GridColDef<UniqueVulnerability>[] = (dedupFieldsQuery.data ?? [])
    .filter((field) => field !== "node_type")
    .map((field) =>
      BUILTIN_DEDUP_FIELD_KEYS.has(field)
        ? {
            field,
            headerName: BUILTIN_LABELS[field] ?? field,
            description: FIELD_PROVENANCE_HELP[field],
            width: field === "oem_vendor" ? 180 : 140,
            // The inventory value wins where an admin has mapped an OEM column to the
            // oem_vendor template field; the scan-parsed CPE vendor is only the fallback.
            // Mirrors _INVENTORY_FIRST_FIELDS in backend/app/api/routes/dashboard.py.
            valueGetter:
              field === "oem_vendor"
                ? (value, row) =>
                    ((row.custom_fields ?? {})[field] as string | undefined) || value || ""
                : undefined,
          }
        : {
            field: `custom:${field}`,
            headerName: templateFieldLabels[field] ?? field,
            description: "Template field mapped from the uploaded inventory.",
            width: 140,
            valueGetter: (_value, row) => (row.custom_fields ?? {})[field] ?? "",
          }
    );

  // Chips for whatever is currently narrowing the table, keyed by the filter they clear.
  const FILTER_LABELS: Record<string, string> = {
    severity: "Severity",
    priority_bucket: "Priority",
    solution_status: "Solution",
    lob: "LOB",
    search: "Search",
  };
  const activeFilters = Object.entries(filters)
    .filter(([key, value]) => value && key in FILTER_LABELS)
    .map(([key, value]) => ({
      key: key as keyof UniqueVulnerabilityFilters,
      label: FILTER_LABELS[key],
      value: String(value).replace(/_/g, " "),
    }));

  // Column order follows the reference screen: what to do about it (priority, score) before
  // what it is (name, node, OEM), then the evidence (hosts, CVE, EPSS) and last the
  // provenance. The weighted score is what actually orders this table (see the ORDER BY in
  // backend/app/api/routes/vulnerability_groups.py), so it sits beside the bucket it
  // produced - otherwise the ranking looks arbitrary.
  const columns: GridColDef<UniqueVulnerability>[] = [
    {
      field: "priority_bucket",
      headerName: "Priority",
      width: 100,
      renderCell: (params) => <PriorityBadge value={params.value as string} />,
    },
    {
      field: "risk_score",
      headerName: "Risk Score",
      width: 120,
      type: "number",
      align: "left",
      headerAlign: "left",
      description:
        "Deterministic 0-100 weighted score from the signals configured on Settings → Scoring.",
      renderCell: (params) => (
        <RiskScore
          value={params.value == null || params.value === "" ? null : Number(params.value)}
          bucket={params.row.priority_bucket}
        />
      ),
    },
    {
      field: "vulnerability_name",
      headerName: "Vulnerability Name",
      flex: 2,
      minWidth: 260,
      // KEV / exploit / inventory markers ride with the name rather than in a Tags column
      // of their own - they qualify the vulnerability, they are not a separate fact.
      renderCell: (params) => (
        <Stack
          direction="row"
          alignItems="center"
          spacing={0.75}
          sx={{ width: "100%", minWidth: 0 }}
        >
          <Box
            sx={{
              overflow: "hidden",
              textOverflow: "ellipsis",
              whiteSpace: "nowrap",
              fontWeight: 500,
            }}
            title={params.value as string}
          >
            {params.value as string}
          </Box>
          {params.row.is_kev && <MetaTag label="KEV" title="In CISA's Known Exploited catalog" />}
          {params.row.exploit_sources.length > 0 && (
            <MetaTag
              label="Exploit"
              tone="alarm"
              title={`Public exploit: ${params.row.exploit_sources.join(", ")}`}
            />
          )}
          {params.row.not_in_inventory && (
            <MetaTag label="No inv" title="Host is not in the mapped inventory" />
          )}
          {params.row.tags.map((tag) => (
            <MetaTag key={tag} label={tagLabel(tag)} />
          ))}
        </Stack>
      ),
    },
    {
      field: "max_severity",
      headerName: "Severity",
      width: 100,
      renderCell: (params) => <SeverityBadge value={params.value as string} />,
    },
    {
      field: "node_type",
      headerName: "Node Type",
      description: FIELD_PROVENANCE_HELP.node_type,
      width: 130,
    },
    ...dedupFieldColumns,
    { field: "host_count", headerName: "Hosts", width: 80, type: "number" },
    {
      field: "cve_list",
      headerName: "CVE",
      width: 150,
      sortable: false,
      renderCell: (params) => {
        const cves = (params.value as string[]) ?? [];
        if (cves.length === 0) return <Typography color="text.disabled">—</Typography>;
        return (
          <Typography className="mono" noWrap title={cves.join(", ")}>
            {cves[0]}
            {cves.length > 1 && (
              <Box component="span" sx={{ color: "text.secondary" }}>
                {` +${cves.length - 1}`}
              </Box>
            )}
          </Typography>
        );
      },
    },
    {
      field: "epss_score",
      headerName: "EPSS",
      width: 80,
      type: "number",
      align: "left",
      headerAlign: "left",
      description: "Exploit Prediction Scoring System probability, 0-1.",
      renderCell: (params) =>
        params.value == null ? (
          <Typography color="text.disabled">—</Typography>
        ) : (
          <Typography className="mono">{Number(params.value).toFixed(2)}</Typography>
        ),
    },
    {
      field: "solution_status",
      headerName: "Solution",
      width: 150,
      renderCell: (params) => <SolutionStatusBadge value={params.value as string} />,
    },
    {
      field: "priority_source",
      headerName: "Source",
      width: 150,
      description: "Which tier set the bucket: the weighted score, an SOP rule, or an exploit feed.",
      renderCell: (params) => (
        <PrioritySourceCell value={params.value} labels={PRIORITY_SOURCE_LABEL} />
      ),
    },
    { field: "lob", headerName: "LOB", width: 130 },
    { field: "owner", headerName: "Owner", width: 150 },
    {
      field: "priority_rationale",
      headerName: "Remarks",
      flex: 2,
      minWidth: 240,
      renderCell: (params) => (
        <span title={(params.value as string) ?? ""}>{params.value ?? ""}</span>
      ),
    },
  ];

  return (
    // The table is the page: it takes whatever height is left under the 48px bar and the
    // 24px page gutter, so the reader scrolls rows, not the page.
    <Stack spacing={2} sx={{ height: "calc(100vh - 96px)", minHeight: 560 }}>
      <PageHeader
        title="Unique Vulnerabilities"
        description="One row per distinct vulnerability after deduplication, scoped to a line of business."
        actions={
          <>
            {isReprioritizing && reprioritizeStatusQuery.data && (
              <Typography variant="body2" color="text.secondary">
                Reprioritizing… {reprioritizeStatusQuery.data.done}/
                {reprioritizeStatusQuery.data.total}
              </Typography>
            )}
            {reprioritizeStatusQuery.data?.status === "cancelled" && (
              <Typography variant="body2" color="warning.main">
                Stopped at {reprioritizeStatusQuery.data.done}/
                {reprioritizeStatusQuery.data.total}
              </Typography>
            )}
            {selectedIds.length > 0 && (
              <Button
                variant="outlined"
                disabled={reprioritizeSelectedMutation.isPending}
                onClick={() => reprioritizeSelectedMutation.mutate()}
              >
                {reprioritizeSelectedMutation.isPending
                  ? "Reprioritizing…"
                  : `Reprioritize selected (${selectedIds.length})`}
              </Button>
            )}
            {isReprioritizing ? (
              <Button
                variant="outlined"
                color="error"
                disabled={stopMutation.isPending}
                onClick={() => stopMutation.mutate()}
              >
                Stop
              </Button>
            ) : (
              <Button
                variant="outlined"
                disabled={reprioritizeMutation.isPending}
                onClick={() => reprioritizeMutation.mutate()}
              >
                Reprioritize all
              </Button>
            )}
          </>
        }
      />
      {reprioritizeMutation.isError && (
        <Alert severity="error">{(reprioritizeMutation.error as Error).message}</Alert>
      )}
      {reprioritizeSelectedMutation.isError && (
        <Alert severity="error">
          {(reprioritizeSelectedMutation.error as Error).message}
        </Alert>
      )}
      {reprioritizeSelectedMutation.isSuccess && (
        <Alert severity="success">
          Reprioritized {reprioritizeSelectedMutation.data?.length} vulnerability(ies).
        </Alert>
      )}
      {isError && (
        <Alert severity="error">
          Failed to load vulnerabilities: {(error as Error).message}
        </Alert>
      )}

      {/* Toolbar and grid share one frame, as on the reference screen: the filters visibly
          belong to the table they narrow rather than floating above it. */}
      <Paper
        variant="outlined"
        sx={{ flex: 1, minHeight: 420, display: "flex", flexDirection: "column", overflow: "hidden" }}
      >
        <Stack
          direction="row"
          flexWrap="wrap"
          useFlexGap
          spacing={1}
          alignItems="center"
          sx={{ p: 1, borderBottom: "1px solid", borderColor: "divider" }}
        >
        <OutlinedInput
          value={filters.search ?? ""}
          onChange={(e) => setFilters((f) => ({ ...f, search: e.target.value || undefined }))}
          placeholder="Filter vulnerabilities…"
          inputProps={{ "aria-label": "Filter vulnerabilities" }}
          startAdornment={
            <InputAdornment position="start">
              <FilterListIcon sx={{ fontSize: 16, color: "text.secondary" }} />
            </InputAdornment>
          }
          sx={{ width: 216, height: 32 }}
        />
        <FilterSelect
          label="Severity"
          value={filters.severity ?? ""}
          options={["critical", "high", "medium", "low", "info"]}
          onChange={(value) => setFilters((f) => ({ ...f, severity: value }))}
        />
        <FilterSelect
          label="Priority"
          value={filters.priority_bucket ?? ""}
          options={["critical", "high", "medium", "low"]}
          onChange={(value) => setFilters((f) => ({ ...f, priority_bucket: value }))}
        />
        <FilterSelect
          label="Solution status"
          value={filters.solution_status ?? ""}
          options={SOLUTION_STATUS_OPTIONS.map((opt) => opt.value)}
          onChange={(value) => setFilters((f) => ({ ...f, solution_status: value }))}
        />
        <OutlinedInput
          value={filters.lob ?? ""}
          onChange={(e) => setFilters((f) => ({ ...f, lob: e.target.value || undefined }))}
          placeholder="Line of business"
          inputProps={{ "aria-label": "Line of business" }}
          sx={{ width: 176, height: 32 }}
        />

        {activeFilters.length > 0 && (
          <>
            <Divider orientation="vertical" flexItem sx={{ height: 24, alignSelf: "center" }} />
            {activeFilters.map((entry) => (
              <FilterChip
                key={entry.key}
                field={entry.label}
                value={entry.value}
                onClear={() => setFilters((f) => ({ ...f, [entry.key]: undefined }))}
              />
            ))}
            <Button variant="text" onClick={() => setFilters({})} sx={{ textDecoration: "underline" }}>
              Clear all
            </Button>
          </>
        )}
        </Stack>

        <DataGrid
          rows={data?.items ?? []}
          columns={columns}
          loading={isLoading}
          checkboxSelection
          disableRowSelectionOnClick
          rowSelectionModel={selectedIds}
          onRowSelectionModelChange={(model) => setSelectedIds(model as string[])}
          onRowClick={(params) => setSelectedGroupId(params.id as string)}
          getRowClassName={(params) =>
            params.row.has_conflicting_status ? "row-conflict" : ""
          }
          sx={{
            // The grid is the panel's body: its own frame would double the hairline.
            border: 0,
            borderRadius: 0,
            flex: 1,
            minHeight: 0,
            "& .row-conflict": {
              bgcolor: "color-mix(in srgb, var(--mui-palette-error-main) 8%, transparent)",
            },
            "& .MuiDataGrid-row": { cursor: "pointer" },
          }}
          initialState={{ pagination: { paginationModel: { pageSize: 50 } } }}
          pageSizeOptions={[25, 50, 100]}
        />
      </Paper>

      <GroupDetailDialog groupId={selectedGroupId} onClose={() => setSelectedGroupId(null)} />
    </Stack>
  );
}
