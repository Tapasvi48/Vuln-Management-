import { useMemo, useState } from "react";
import {
  Alert,
  Box,
  Grid,
  MenuItem,
  Select,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  ToggleButton,
  ToggleButtonGroup,
  Typography,
} from "@mui/material";
import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import {
  getDashboardBreakdown,
  getDashboardSummary,
  listLobs,
  listTemplateFields,
} from "../api/client";
import { ShareBar } from "../components/charts/ShareBar";
import { StackedBreakdownChart } from "../components/charts/StackedBreakdownChart";
import {
  PRIORITY_ORDER,
  SEVERITY_ORDER,
  SOLUTION_STATUS_ORDER,
  StatusDimension,
  humanizeValue,
  useChartTokens,
} from "../components/charts/chartTokens";
import { FIELD_PROVENANCE_HELP, OEM_PROVENANCE_HELP } from "../components/charts/fieldProvenance";
import { BarRows } from "../components/ui/BarRows";
import { KpiTile } from "../components/ui/KpiTile";
import { Panel } from "../components/ui/Panel";
import { SEVERITY_MARK } from "../theme/stitch";

type Provenance = "inventory" | "scan" | "platform";

interface Dimension {
  value: string;
  label: string;
  provenance: Provenance;
  help?: string;
}

/** Height of the paired distribution cards, so the two columns line up exactly. */
const CARD_HEIGHT = 256;

/**
 * Dimensions that always exist. Everything else is discovered at runtime from the admin's
 * template definitions, so a field added on the Template Settings page shows up here without
 * a code change.
 */
const BUILTIN_DIMENSIONS: Dimension[] = [
  {
    value: "lob",
    label: "Line of business",
    provenance: "platform",
    help: "The LOB the scan was uploaded into.",
  },
  {
    value: "node_type",
    label: "Node type",
    provenance: "inventory",
    help: FIELD_PROVENANCE_HELP.node_type,
  },
  {
    value: "owner",
    label: "Owner",
    provenance: "inventory",
    help: FIELD_PROVENANCE_HELP.owner,
  },
  {
    value: "oem_vendor",
    label: "OEM (from inventory)",
    provenance: "inventory",
    help: OEM_PROVENANCE_HELP,
  },
];

/** Workflow state - useful as a *split*, meaningless as a thing to break down by. */
const NON_GROUPABLE = new Set(["status", "solution_status", "lob", "node_type", "owner"]);

const STATUS_DIMENSIONS: { value: StatusDimension; label: string }[] = [
  { value: "solution_status", label: "Solution status" },
  { value: "status", label: "Workflow status" },
  { value: "priority_bucket", label: "Priority" },
  { value: "max_severity", label: "Severity" },
];

const PROVENANCE_LABEL: Record<Provenance, string> = {
  inventory: "From inventory",
  scan: "From scan",
  platform: "Platform",
};

/** The compact field control used across the dashboard: caps label over a bare select. */
function FieldControl({
  label,
  children,
  width = 192,
}: {
  label: string;
  children: React.ReactNode;
  width?: number;
}) {
  return (
    <Stack spacing={0.5} sx={{ width }}>
      <Typography variant="overline" color="text.secondary">
        {label}
      </Typography>
      {children}
    </Stack>
  );
}

export function DashboardPage() {
  const navigate = useNavigate();
  const tokens = useChartTokens();

  // One filter row, above everything it scopes: every chart, tile and table below re-renders
  // against the same slice, so the numbers always agree.
  const [lob, setLob] = useState<string>("");
  const [groupBy, setGroupBy] = useState<string>("lob");
  const [statusDimension, setStatusDimension] = useState<StatusDimension>("solution_status");
  const [explorerView, setExplorerView] = useState<"chart" | "table">("chart");

  const lobFilter = lob || undefined;

  const lobsQuery = useQuery({ queryKey: ["lobs"], queryFn: () => listLobs() });
  const templateFieldsQuery = useQuery({
    queryKey: ["template-fields"],
    queryFn: listTemplateFields,
  });

  const summaryQuery = useQuery({
    queryKey: ["dashboard-summary", lobFilter ?? null],
    queryFn: () => getDashboardSummary(lobFilter),
    refetchInterval: 15000,
    // Hold the previous render while a refetch is in flight - no skeleton flash, no jump.
    placeholderData: (previous) => previous,
  });

  const dimensions = useMemo<Dimension[]>(() => {
    const custom = (templateFieldsQuery.data ?? [])
      .filter((field) => !NON_GROUPABLE.has(field.field_key))
      .filter(
        (field) => !BUILTIN_DIMENSIONS.some((builtin) => builtin.value === field.field_key)
      )
      .map<Dimension>((field) => ({
        value: field.field_key,
        label: field.label,
        provenance: "inventory",
        help: field.is_system
          ? "System template field."
          : "Admin-defined template field, populated by the inventory match.",
      }));
    return [...BUILTIN_DIMENSIONS, ...custom];
  }, [templateFieldsQuery.data]);

  const activeDimension =
    dimensions.find((dimension) => dimension.value === groupBy) ?? BUILTIN_DIMENSIONS[0];

  const breakdownQuery = useQuery({
    queryKey: ["dashboard-breakdown", groupBy, lobFilter ?? null, statusDimension],
    queryFn: () =>
      getDashboardBreakdown({
        group_by: groupBy,
        lob: lobFilter,
        status_dimension: statusDimension,
      }),
    placeholderData: (previous) => previous,
  });

  const summary = summaryQuery.data;
  const criticalCount = summary?.by_severity.find((b) => b.key === "critical")?.count ?? 0;
  const prioritizedCount =
    summary?.by_priority_bucket
      .filter((b) => b.key !== "Unassigned")
      .reduce((sum, b) => sum + b.count, 0) ?? 0;
  const unresolvedCount =
    summary?.by_solution_status.find((b) => b.key === "solution_not_available")?.count ?? 0;

  const severityRows = useMemo(() => {
    const byKey = new Map((summary?.by_severity ?? []).map((b) => [b.key, b.count]));
    return SEVERITY_ORDER.filter((key) => byKey.has(key)).map((key) => ({
      key,
      label: humanizeValue(key),
      value: byKey.get(key) ?? 0,
      color: tokens.severityColor(key),
    }));
  }, [summary?.by_severity, tokens]);

  const priorityRows = useMemo(() => {
    const byKey = new Map((summary?.by_priority_bucket ?? []).map((b) => [b.key, b.count]));
    const known = PRIORITY_ORDER.filter((key) => byKey.has(key));
    const extras = [...byKey.keys()].filter((key) => !PRIORITY_ORDER.includes(key));
    return [...known, ...extras].map((key) => ({
      key,
      label: humanizeValue(key),
      value: byKey.get(key) ?? 0,
      color: tokens.priorityColor(key),
    }));
  }, [summary?.by_priority_bucket, tokens]);

  const solutionSegments = useMemo(() => {
    const byKey = new Map((summary?.by_solution_status ?? []).map((b) => [b.key, b.count]));
    const known = SOLUTION_STATUS_ORDER.filter((key) => byKey.has(key));
    const extras = [...byKey.keys()].filter((key) => !SOLUTION_STATUS_ORDER.includes(key));
    return [...known, ...extras].map((key) => ({
      key,
      count: byKey.get(key) ?? 0,
      color: tokens.statusColor("solution_status", key),
    }));
  }, [summary?.by_solution_status, tokens]);

  const lobRows = (summary?.by_lob ?? []).map((row) => ({
    key: row.key,
    value: row.count,
  }));
  const nodeTypeRows = (summary?.by_node_type ?? []).map((row) => ({
    key: row.key,
    value: row.count,
  }));

  const dimming = summaryQuery.isFetching && !summaryQuery.isLoading;

  return (
    <Stack spacing={2}>
      <Stack
        direction={{ xs: "column", sm: "row" }}
        justifyContent="space-between"
        alignItems={{ xs: "flex-start", sm: "flex-end" }}
        spacing={2}
      >
        <Typography variant="h1">Dashboard</Typography>
        <Stack direction="row" alignItems="center" spacing={1}>
          <Typography variant="body2" color="text.secondary">
            Line of Business
          </Typography>
          <Select
            value={lob}
            onChange={(event) => setLob(event.target.value)}
            displayEmpty
            inputProps={{ "aria-label": "Line of business" }}
            sx={{ minWidth: 160, height: 28 }}
          >
            <MenuItem value="">All Lines</MenuItem>
            {(lobsQuery.data ?? []).map((entry) => (
              <MenuItem key={entry.id} value={entry.name}>
                {entry.name}
              </MenuItem>
            ))}
          </Select>
        </Stack>
      </Stack>

      {summaryQuery.isError && (
        <Alert severity="error">
          Failed to load dashboard: {(summaryQuery.error as Error).message}
        </Alert>
      )}

      {/* KPI band. A single headline number is a stat tile, never a one-bar bar chart. */}
      <Grid container spacing={1}>
        {([
          {
            label: "Total vulnerability groups",
            value: summary?.total_groups ?? 0,
            onClick: () => navigate("/vulnerabilities"),
          },
          {
            label: "Critical",
            value: criticalCount,
            accent: SEVERITY_MARK.critical,
            onClick: () => navigate("/vulnerabilities?severity=critical"),
          },
          { label: "No solution available", value: unresolvedCount },
          { label: "Prioritized", value: prioritizedCount },
          { label: "Conflicting status", value: summary?.conflicting_status.length ?? 0 },
        ] as { label: string; value: number; accent?: string; onClick?: () => void }[]).map((tile) => (
          <Grid item xs={12} sm={6} md={4} lg={2.4} key={tile.label}>
            <KpiTile {...tile} />
          </Grid>
        ))}
      </Grid>

      {/* The two ordered scales: how bad is it, and how much of it have we ranked. */}
      <Grid container spacing={1.5}>
        <Grid item xs={12} md={6}>
          <Panel title="Severity distribution" height={CARD_HEIGHT} dimmed={dimming}>
            <BarRows
              rows={severityRows}
              emptyMessage="No severities recorded yet."
              onRowClick={(row) => navigate(`/vulnerabilities?severity=${row.key}`)}
            />
          </Panel>
        </Grid>
        <Grid item xs={12} md={6}>
          <Panel title="Priority distribution" height={CARD_HEIGHT} dimmed={dimming}>
            <BarRows
              rows={priorityRows}
              emptyMessage="Nothing prioritized yet - run a batch from Settings → Prioritization Test."
              onRowClick={(row) => navigate(`/vulnerabilities?priority_bucket=${row.key}`)}
            />
          </Panel>
        </Grid>
      </Grid>

      <Panel title="Solution status" dimmed={dimming}>
        <ShareBar segments={solutionSegments} emptyMessage="No solution status recorded yet." />
      </Panel>

      {/* The two identity dimensions that are always present. */}
      <Grid container spacing={1.5}>
        <Grid item xs={12} md={6}>
          <Panel title="By Line of Business" height={CARD_HEIGHT} dimmed={dimming}>
            <BarRows
              rows={lobRows}
              labelWidth={128}
              emptyMessage="No LOBs with vulnerability groups yet."
            />
          </Panel>
        </Grid>
        <Grid item xs={12} md={6}>
          <Panel title="By Node Type" height={CARD_HEIGHT} dimmed={dimming}>
            <BarRows
              rows={nodeTypeRows}
              labelWidth={128}
              emptyMessage="No node types yet - upload an inventory and map a node type column."
            />
          </Panel>
        </Grid>
      </Grid>

      {/* Every other dimension, including admin-defined template fields, discovered at runtime. */}
      <Panel
        title="Break down by any field"
        tag={PROVENANCE_LABEL[activeDimension.provenance]}
        dimmed={breakdownQuery.isFetching && !breakdownQuery.isLoading}
        actions={
          <ToggleButtonGroup
            size="small"
            exclusive
            value={explorerView}
            onChange={(_event, next) => next && setExplorerView(next)}
            aria-label="View"
          >
            <ToggleButton value="chart">Chart</ToggleButton>
            <ToggleButton value="table">Table</ToggleButton>
          </ToggleButtonGroup>
        }
      >
        <Stack
          direction={{ xs: "column", sm: "row" }}
          spacing={1.5}
          sx={{ mb: 2, pt: 1, borderTop: "1px dashed", borderColor: "divider" }}
        >
          <FieldControl label="Dimension">
            <Select
              value={groupBy}
              onChange={(event) => setGroupBy(event.target.value)}
              inputProps={{ "aria-label": "Break down by" }}
              sx={{ height: 28 }}
            >
              {dimensions.map((dimension) => (
                <MenuItem key={dimension.value} value={dimension.value}>
                  {dimension.label}
                </MenuItem>
              ))}
            </Select>
          </FieldControl>
          <FieldControl label="Split by">
            <Select
              value={statusDimension}
              onChange={(event) => setStatusDimension(event.target.value as StatusDimension)}
              inputProps={{ "aria-label": "Split by" }}
              sx={{ height: 28 }}
            >
              {STATUS_DIMENSIONS.map((option) => (
                <MenuItem key={option.value} value={option.value}>
                  {option.label}
                </MenuItem>
              ))}
            </Select>
          </FieldControl>
        </Stack>

        {breakdownQuery.isError ? (
          <Alert severity="error">
            Failed to load breakdown: {(breakdownQuery.error as Error).message}
          </Alert>
        ) : (
          <StackedBreakdownChart
            rows={breakdownQuery.data?.rows ?? []}
            statusDimension={statusDimension}
            view={explorerView}
            dimensionLabel={activeDimension.label}
            emptyMessage={`No vulnerability groups carry a value for "${activeDimension.label}" yet.`}
          />
        )}
      </Panel>

      <Panel
        title="Conflicting solution status"
        subtitle="Same vulnerability, different LOB/owner, disagreeing on whether a solution is available."
      >
        {summaryQuery.isLoading && <Typography variant="body2">Loading…</Typography>}
        {!summaryQuery.isLoading && (summary?.conflicting_status.length ?? 0) === 0 && (
          <Typography variant="body2" color="text.secondary">
            No conflicts found.
          </Typography>
        )}
        {(summary?.conflicting_status.length ?? 0) > 0 && (
          <Box sx={{ overflowX: "auto" }}>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>Vulnerability</TableCell>
                  <TableCell>LOB</TableCell>
                  <TableCell>Owner</TableCell>
                  <TableCell>Solution status</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {summary?.conflicting_status.map((row) => (
                  <TableRow
                    key={row.group_id}
                    hover
                    sx={{ cursor: "pointer" }}
                    onClick={() => navigate(`/vulnerabilities?dedup_key=${row.dedup_key}`)}
                  >
                    <TableCell>{row.vulnerability_name}</TableCell>
                    <TableCell>{row.lob}</TableCell>
                    <TableCell>{row.owner ?? "—"}</TableCell>
                    <TableCell>{row.solution_status.replace(/_/g, " ")}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Box>
        )}
      </Panel>
    </Stack>
  );
}
