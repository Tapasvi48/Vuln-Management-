import { useMemo } from "react";
import {
  Box,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Typography,
} from "@mui/material";
import type { BreakdownRow } from "../../api/client";
import { ChartEmptyState } from "./ChartCard";
import { StackedBarRows } from "../ui/BarRows";
import { StatusDimension, humanizeValue, useChartTokens } from "./chartTokens";

interface ShapedRow {
  key: string;
  total: number;
  [statusKey: string]: string | number;
}

interface ShapedData {
  data: ShapedRow[];
  statusKeys: string[];
  statusTotals: Map<string, number>;
}

function shape(rows: BreakdownRow[], maxRows: number): ShapedData {
  const sorted = [...rows].sort((a, b) => b.total - a.total);
  const head = sorted.slice(0, maxRows);
  const tail = sorted.slice(maxRows);

  const toRow = (key: string, sources: BreakdownRow[]): ShapedRow => {
    const row: ShapedRow = { key, total: 0 };
    for (const source of sources) {
      for (const bucket of source.statuses) {
        row[bucket.key] = ((row[bucket.key] as number) ?? 0) + bucket.count;
      }
      row.total += source.total;
    }
    return row;
  };

  const data = head.map((row) => toRow(row.key, [row]));
  // Never generate a 9th colour for a long tail - fold it into one "Other" row.
  if (tail.length > 0) data.push(toRow("Other", tail));

  const totals = new Map<string, number>();
  for (const row of data) {
    for (const [key, value] of Object.entries(row)) {
      if (key === "key" || key === "total") continue;
      totals.set(key, (totals.get(key) ?? 0) + (value as number));
    }
  }
  return { data, statusKeys: [...totals.keys()], statusTotals: totals };
}

/**
 * The dashboard's workhorse: one row per value of the chosen dimension, each split by the
 * chosen status dimension. Stacked (not grouped) because the reader's first question is
 * "how big is this LOB / OEM / node type" and the second is "how is it split" - a stack
 * answers both from one mark.
 *
 * Every stacked segment is separated by a 2px gap in the surface colour, which is also the
 * secondary encoding that lets neighbouring status steps stay distinct. A legend is always
 * present (>= 2 series), and the table view below is the WCAG-clean twin - no value on this
 * chart is reachable only by hovering.
 */
export function StackedBreakdownChart({
  rows,
  statusDimension,
  view = "chart",
  maxRows = 10,
  dimensionLabel,
  emptyMessage = "No vulnerability groups carry a value for this field yet.",
}: {
  rows: BreakdownRow[];
  statusDimension: StatusDimension;
  view?: "chart" | "table";
  maxRows?: number;
  dimensionLabel: string;
  emptyMessage?: string;
}) {
  const tokens = useChartTokens();

  const { data, statusKeys } = useMemo(() => {
    const shaped = shape(rows, maxRows);
    const canonical = tokens.statusOrder(statusDimension);
    const known = canonical.filter((key) => shaped.statusKeys.includes(key));
    const extras = shaped.statusKeys
      .filter((key) => !canonical.includes(key))
      .sort((a, b) => (shaped.statusTotals.get(b) ?? 0) - (shaped.statusTotals.get(a) ?? 0));
    return { data: shaped.data, statusKeys: [...known, ...extras] };
  }, [rows, maxRows, statusDimension, tokens]);

  if (data.length === 0 || statusKeys.length === 0) {
    return <ChartEmptyState message={emptyMessage} />;
  }

  const colorFor = (key: string) => tokens.statusColor(statusDimension, key);

  const legend = (
    <Stack
      direction="row"
      flexWrap="wrap"
      useFlexGap
      spacing={2}
      sx={{ mb: 1.5 }}
      component="ul"
      aria-label="Legend"
      style={{ listStyle: "none", padding: 0, margin: 0 }}
    >
      {statusKeys.map((key) => (
        <Stack key={key} component="li" direction="row" alignItems="center" spacing={0.75}>
          <Box
            aria-hidden
            sx={{ width: 10, height: 10, borderRadius: 0.5, bgcolor: colorFor(key) }}
          />
          <Typography variant="caption" color="text.secondary">
            {humanizeValue(key)}
          </Typography>
        </Stack>
      ))}
    </Stack>
  );

  if (view === "table") {
    return (
      <Box>
        {legend}
        <TableContainer sx={{ maxHeight: 420 }}>
          <Table size="small" stickyHeader>
            <TableHead>
              <TableRow>
                <TableCell>{dimensionLabel}</TableCell>
                {statusKeys.map((key) => (
                  <TableCell key={key} align="right">
                    {humanizeValue(key)}
                  </TableCell>
                ))}
                <TableCell align="right">Total</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {data.map((row) => (
                <TableRow key={row.key} hover>
                  <TableCell>{humanizeValue(row.key)}</TableCell>
                  {statusKeys.map((key) => (
                    <TableCell
                      key={key}
                      align="right"
                      sx={{ fontVariantNumeric: "tabular-nums" }}
                    >
                      {((row[key] as number) ?? 0).toLocaleString()}
                    </TableCell>
                  ))}
                  <TableCell
                    align="right"
                    sx={{ fontWeight: 600, fontVariantNumeric: "tabular-nums" }}
                  >
                    {row.total.toLocaleString()}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      </Box>
    );
  }

  return (
    <Box>
      {legend}
      <Box>
        <StackedBarRows
          rows={data.map((row) => ({
            key: row.key,
            label: humanizeValue(row.key),
            total: row.total,
            segments: statusKeys.map((key) => ({
              key,
              value: (row[key] as number) ?? 0,
              color: colorFor(key),
            })),
          }))}
        />
      </Box>
    </Box>
  );
}
