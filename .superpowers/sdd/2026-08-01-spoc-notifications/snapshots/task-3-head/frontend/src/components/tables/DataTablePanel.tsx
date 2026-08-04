import { ReactNode, useMemo, useState } from "react";
import {
  Box,
  Button,
  Checkbox,
  Chip,
  Divider,
  Drawer,
  FormControlLabel,
  IconButton,
  InputAdornment,
  MenuItem,
  Paper,
  Popover,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import CloseIcon from "@mui/icons-material/Close";
import SearchIcon from "@mui/icons-material/Search";
import ViewColumnIcon from "@mui/icons-material/ViewColumn";
import {
  DataGrid,
  GridColDef,
  GridColumnVisibilityModel,
  GridRowParams,
} from "@mui/x-data-grid";
import { useColumnVisibility } from "./useColumnVisibility";
import type { SelectFilterDef, TableFilters } from "./useTableFilters";

/** A column plus the metadata the picker and the detail drawer need.
 *  An intersection, not `extends`: GridColDef is a union type. */
export type PanelColumn = GridColDef & {
  /** Grouping label in the column picker, e.g. "From scan" / "From inventory". */
  group?: string;
  /** Rendered full-width (not truncated) in the row detail drawer. */
  longText?: boolean;
};

function ColumnPicker({
  columns,
  model,
  onChange,
  onReset,
  isCustomized,
}: {
  columns: PanelColumn[];
  model: GridColumnVisibilityModel;
  onChange: (next: GridColumnVisibilityModel) => void;
  onReset: () => void;
  isCustomized: boolean;
}) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const [query, setQuery] = useState("");

  const groups = useMemo(() => {
    const out = new Map<string, PanelColumn[]>();
    const needle = query.trim().toLowerCase();
    for (const col of columns) {
      const label = String(col.headerName ?? col.field);
      if (needle && !label.toLowerCase().includes(needle)) continue;
      const key = col.group ?? "Other";
      if (!out.has(key)) out.set(key, []);
      out.get(key)!.push(col);
    }
    return [...out.entries()];
  }, [columns, query]);

  const visibleCount = columns.filter((c) => model[c.field] !== false).length;

  const setAll = (visible: boolean) =>
    onChange(Object.fromEntries(columns.map((c) => [c.field, visible])));

  return (
    <>
      <Button
        size="small"
        variant="outlined"
        color="inherit"
        startIcon={<ViewColumnIcon fontSize="small" />}
        onClick={(e) => setAnchor(e.currentTarget)}
      >
        Columns ({visibleCount}/{columns.length})
      </Button>
      <Popover
        open={Boolean(anchor)}
        anchorEl={anchor}
        onClose={() => setAnchor(null)}
        anchorOrigin={{ vertical: "bottom", horizontal: "left" }}
        slotProps={{ paper: { variant: "outlined", sx: { width: 320 } } }}
      >
        <Box sx={{ p: 1.5 }}>
          <TextField
            fullWidth
            placeholder="Find a column…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            InputProps={{
              startAdornment: (
                <InputAdornment position="start">
                  <SearchIcon fontSize="small" />
                </InputAdornment>
              ),
            }}
          />
        </Box>
        <Divider />
        <Box sx={{ maxHeight: 380, overflowY: "auto", px: 1.5, py: 1 }}>
          {groups.map(([group, cols]) => (
            <Box key={group} sx={{ mb: 1 }}>
              <Typography
                variant="caption"
                color="text.secondary"
                sx={{ textTransform: "uppercase", letterSpacing: "0.04em", fontWeight: 600 }}
              >
                {group}
              </Typography>
              <Stack>
                {cols.map((col) => (
                  <FormControlLabel
                    key={col.field}
                    sx={{ ml: 0, "& .MuiFormControlLabel-label": { fontSize: "0.8125rem" } }}
                    control={
                      <Checkbox
                        size="small"
                        checked={model[col.field] !== false}
                        onChange={(e) =>
                          onChange({ ...model, [col.field]: e.target.checked })
                        }
                      />
                    }
                    label={String(col.headerName ?? col.field)}
                  />
                ))}
              </Stack>
            </Box>
          ))}
          {groups.length === 0 && (
            <Typography variant="body2" color="text.secondary" sx={{ py: 2 }}>
              No column matches “{query}”.
            </Typography>
          )}
        </Box>
        <Divider />
        <Stack direction="row" spacing={1} sx={{ p: 1.5 }}>
          <Button size="small" onClick={() => setAll(true)}>
            Show all
          </Button>
          <Button size="small" onClick={() => setAll(false)}>
            Hide all
          </Button>
          <Box sx={{ flexGrow: 1 }} />
          <Button size="small" onClick={onReset} disabled={!isCustomized}>
            Reset
          </Button>
        </Stack>
      </Popover>
    </>
  );
}

function FilterBar<R>({
  filters,
  defs,
  searchPlaceholder,
  trailing,
}: {
  filters: TableFilters<R>;
  defs: SelectFilterDef<R>[];
  searchPlaceholder: string;
  trailing?: ReactNode;
}) {
  return (
    <Stack spacing={1.5}>
      <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap alignItems="center">
        <TextField
          value={filters.search}
          onChange={(e) => filters.setSearch(e.target.value)}
          placeholder={searchPlaceholder}
          sx={{ minWidth: 260, flexGrow: 1, maxWidth: 420 }}
          InputProps={{
            startAdornment: (
              <InputAdornment position="start">
                <SearchIcon fontSize="small" />
              </InputAdornment>
            ),
          }}
        />
        {defs.map((def) => (
          <TextField
            key={def.key}
            select
            label={def.label}
            value={filters.selected[def.key] ?? ""}
            onChange={(e) => filters.setSelected(def.key, e.target.value)}
            sx={{ minWidth: 170 }}
          >
            <MenuItem value="">All</MenuItem>
            {(filters.options[def.key] ?? []).map((option) => (
              <MenuItem key={option} value={option}>
                {option}
              </MenuItem>
            ))}
          </TextField>
        ))}
        <Box sx={{ flexGrow: 1 }} />
        {trailing}
      </Stack>
      {filters.activeChips.length > 0 && (
        <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap alignItems="center">
          {filters.activeChips.map((chip) => (
            <Chip
              key={chip.key}
              size="small"
              variant="outlined"
              label={chip.label}
              onDelete={chip.onClear}
            />
          ))}
          <Button size="small" onClick={filters.clearAll}>
            Clear all
          </Button>
        </Stack>
      )}
    </Stack>
  );
}

function RowDetailDrawer({
  columns,
  row,
  title,
  onClose,
}: {
  columns: PanelColumn[];
  row: Record<string, unknown> | null;
  title: string;
  onClose: () => void;
}) {
  return (
    <Drawer
      anchor="right"
      open={row !== null}
      onClose={onClose}
      slotProps={{ paper: { sx: { width: { xs: "100%", sm: 520 } } } }}
    >
      <Stack
        direction="row"
        alignItems="center"
        justifyContent="space-between"
        sx={{ p: 2, borderBottom: 1, borderColor: "divider" }}
      >
        <Typography variant="h2" sx={{ minWidth: 0, overflowWrap: "anywhere" }}>
          {title}
        </Typography>
        <IconButton size="small" onClick={onClose} aria-label="Close details">
          <CloseIcon fontSize="small" />
        </IconButton>
      </Stack>
      <Box sx={{ p: 2, overflowY: "auto" }}>
        <Stack spacing={2}>
          {row &&
            columns.map((col) => {
              const value = col.valueGetter
                ? // eslint-disable-next-line @typescript-eslint/no-explicit-any
                  (col.valueGetter as any)(undefined, row, col, undefined)
                : row[col.field];
              const text =
                value == null || value === "" || (Array.isArray(value) && value.length === 0)
                  ? "—"
                  : Array.isArray(value)
                    ? value.join(", ")
                    : String(value);
              return (
                <Box key={col.field}>
                  <Typography
                    variant="caption"
                    color="text.secondary"
                    sx={{ textTransform: "uppercase", letterSpacing: "0.04em", fontWeight: 600 }}
                  >
                    {String(col.headerName ?? col.field)}
                  </Typography>
                  <Typography
                    variant="body2"
                    sx={{
                      mt: 0.25,
                      whiteSpace: col.longText ? "pre-wrap" : "normal",
                      overflowWrap: "anywhere",
                      color: text === "—" ? "text.disabled" : "text.primary",
                    }}
                  >
                    {text}
                  </Typography>
                </Box>
              );
            })}
        </Stack>
      </Box>
    </Drawer>
  );
}

export interface DataTablePanelProps<R> {
  /** localStorage key for this table's column visibility. */
  storageKey: string;
  description?: ReactNode;
  columns: PanelColumn[];
  /** Fields visible when the user has not customised anything. */
  defaultVisible: string[];
  filters: TableFilters<R>;
  filterDefs: SelectFilterDef<R>[];
  searchPlaceholder: string;
  loading: boolean;
  /** Total before filtering, for the "N of M" count. */
  totalCount: number;
  unitLabel: string;
  getRowId?: (row: R) => string;
  /** Title for the row detail drawer; omit to disable the drawer. */
  detailTitle?: (row: R) => string;
  /** Handle the row click yourself instead of opening the built-in drawer. */
  onRowClick?: (row: R) => void;
  emptyMessage: ReactNode;
  toolbarExtra?: ReactNode;
  height?: number;
}

/** The one tabular surface: filter bar, column picker, count, grid, row detail.
 *
 * Everything that shows rows of template-driven data uses this, so density, the empty
 * state, the truncation rules and where the filters live are decided once. */
export function DataTablePanel<R extends object>({
  storageKey,
  description,
  columns,
  defaultVisible,
  filters,
  filterDefs,
  searchPlaceholder,
  loading,
  totalCount,
  unitLabel,
  getRowId,
  detailTitle,
  onRowClick,
  emptyMessage,
  toolbarExtra,
  height = 620,
}: DataTablePanelProps<R>) {
  const [detailRow, setDetailRow] = useState<R | null>(null);

  const defaults = useMemo(() => {
    const visible = new Set(defaultVisible);
    return Object.fromEntries(columns.map((c) => [c.field, visible.has(c.field)]));
  }, [columns, defaultVisible]);

  const { model, setModel, reset, isCustomized } = useColumnVisibility(storageKey, defaults);

  const shown = filters.rows.length;

  return (
    <Stack spacing={2}>
      {description && (
        <Typography variant="body2" color="text.secondary" sx={{ maxWidth: "90ch" }}>
          {description}
        </Typography>
      )}

      <Paper variant="outlined" sx={{ p: 2 }}>
        <FilterBar
          filters={filters}
          defs={filterDefs}
          searchPlaceholder={searchPlaceholder}
          trailing={
            <Stack direction="row" spacing={1} alignItems="center">
              {toolbarExtra}
              <ColumnPicker
                columns={columns}
                model={model}
                onChange={setModel}
                onReset={reset}
                isCustomized={isCustomized}
              />
            </Stack>
          }
        />
      </Paper>

      <Stack direction="row" spacing={1} alignItems="baseline">
        <Typography variant="body2" color="text.secondary">
          {loading
            ? "Loading…"
            : shown === totalCount
              ? `${totalCount.toLocaleString()} ${unitLabel}`
              : `${shown.toLocaleString()} of ${totalCount.toLocaleString()} ${unitLabel}`}
        </Typography>
      </Stack>

      <Box sx={{ height, width: "100%" }}>
        <DataGrid
          rows={filters.rows as unknown as readonly never[]}
          columns={columns as GridColDef<never>[]}
          loading={loading}
          disableRowSelectionOnClick
          getRowId={getRowId as ((row: never) => string) | undefined}
          columnVisibilityModel={model}
          onColumnVisibilityModelChange={setModel}
          onRowClick={
            onRowClick
              ? (params: GridRowParams) => onRowClick(params.row as R)
              : detailTitle
                ? (params: GridRowParams) => setDetailRow(params.row as R)
                : undefined
          }
          sx={
            onRowClick || detailTitle
              ? { "& .MuiDataGrid-row": { cursor: "pointer" } }
              : undefined
          }
          initialState={{ pagination: { paginationModel: { pageSize: 50 } } }}
          pageSizeOptions={[25, 50, 100, 250]}
          slots={{
            noRowsOverlay: () => (
              <Stack alignItems="center" justifyContent="center" sx={{ height: "100%", p: 3 }}>
                <Typography variant="body2" color="text.secondary" textAlign="center">
                  {totalCount > 0 ? "No rows match the current filters." : emptyMessage}
                </Typography>
                {totalCount > 0 && (
                  <Button size="small" sx={{ mt: 1 }} onClick={filters.clearAll}>
                    Clear filters
                  </Button>
                )}
              </Stack>
            ),
          }}
        />
      </Box>

      {detailTitle && (
        <RowDetailDrawer
          columns={columns}
          row={detailRow as Record<string, unknown> | null}
          title={detailRow ? detailTitle(detailRow) : ""}
          onClose={() => setDetailRow(null)}
        />
      )}
    </Stack>
  );
}
