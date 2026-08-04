import { Box, Stack, Tooltip, Typography } from "@mui/material";
import { COLOR, NEUTRAL_MARK, RADIUS } from "../../theme/stitch";
import { PanelEmptyState } from "./Panel";
import { humanizeValue } from "../charts/chartTokens";

export interface BarRow {
  key: string;
  label?: string;
  value: number;
  /** Mark colour. Omit for the neutral fill nominal categories use. */
  color?: string;
}

/**
 * The distribution bar list the Dashboard uses everywhere: right-aligned label, a full-width
 * track, and the count in mono at the end.
 *
 * Bars are scaled against the largest row, not the total, so the shortest bar is still
 * readable - the number beside it carries the exact value. Rows keep their given order,
 * because every scale drawn this way is ordinal or already sorted.
 */
export function BarRows({
  rows,
  labelWidth = 80,
  emptyMessage = "Nothing to show yet.",
  onRowClick,
}: {
  rows: BarRow[];
  labelWidth?: number;
  emptyMessage?: string;
  onRowClick?: (row: BarRow) => void;
}) {
  const visible = rows.filter((row) => row.value > 0);
  if (visible.length === 0) return <PanelEmptyState message={emptyMessage} />;

  const max = Math.max(...visible.map((row) => row.value));

  return (
    <Stack spacing={1} sx={{ height: "100%", overflowY: "auto", pr: 0.5 }}>
      {visible.map((row) => {
        const label = row.label ?? humanizeValue(row.key);
        return (
          <Stack
            key={row.key}
            direction="row"
            alignItems="center"
            spacing={1}
            onClick={onRowClick ? () => onRowClick(row) : undefined}
            sx={{
              cursor: onRowClick ? "pointer" : "default",
              "&:hover .bar-fill": onRowClick ? { filter: "brightness(0.92)" } : undefined,
            }}
          >
            <Tooltip title={label}>
              <Typography
                variant="body2"
                color="text.secondary"
                noWrap
                sx={{ width: labelWidth, flexShrink: 0, textAlign: "right" }}
              >
                {label}
              </Typography>
            </Tooltip>
            <Box
              sx={{
                flexGrow: 1,
                height: 12,
                minWidth: 0,
                bgcolor: COLOR.surfaceContainer,
                borderRadius: `${RADIUS.pill}px`,
                overflow: "hidden",
              }}
            >
              <Box
                className="bar-fill"
                sx={{
                  width: `${Math.max((row.value / max) * 100, 1)}%`,
                  height: "100%",
                  bgcolor: row.color ?? NEUTRAL_MARK,
                  transition: "width 200ms ease, filter 120ms ease",
                }}
              />
            </Box>
            <Typography
              className="mono"
              sx={{ width: 44, flexShrink: 0, textAlign: "right" }}
            >
              {row.value.toLocaleString()}
            </Typography>
          </Stack>
        );
      })}
    </Stack>
  );
}

export interface StackedRow {
  key: string;
  label?: string;
  total: number;
  segments: { key: string; value: number; color: string }[];
}

/**
 * The same row form, split by a second dimension: one 16px track per category, segments in
 * a fixed order, total in mono at the end. Segment identity is always spelled out in the
 * legend above, so colour never carries meaning on its own.
 */
export function StackedBarRows({
  rows,
  labelWidth = 96,
  emptyMessage = "Nothing to show yet.",
}: {
  rows: StackedRow[];
  labelWidth?: number;
  emptyMessage?: string;
}) {
  const visible = rows.filter((row) => row.total > 0);
  if (visible.length === 0) return <PanelEmptyState message={emptyMessage} />;

  const max = Math.max(...visible.map((row) => row.total));

  return (
    <Stack spacing={1}>
      {visible.map((row) => {
        const label = row.label ?? humanizeValue(row.key);
        return (
          <Stack key={row.key} direction="row" alignItems="center" spacing={1}>
            <Tooltip title={label}>
              <Typography
                variant="body2"
                color="text.secondary"
                noWrap
                sx={{ width: labelWidth, flexShrink: 0, textAlign: "right" }}
              >
                {label}
              </Typography>
            </Tooltip>
            <Box
              sx={{
                flexGrow: 1,
                minWidth: 0,
                height: 16,
                bgcolor: COLOR.surfaceContainer,
                borderRadius: `${RADIUS.sm}px`,
                overflow: "hidden",
                display: "flex",
              }}
            >
              {/* The track is always full width; the segments fill the share of it this
                  row's total claims against the largest row, so rows stay comparable. */}
              {row.segments
                .filter((segment) => segment.value > 0)
                .map((segment) => (
                  <Tooltip
                    key={segment.key}
                    title={`${humanizeValue(segment.key)}: ${segment.value.toLocaleString()}`}
                  >
                    <Box
                      sx={{
                        width: `${(segment.value / max) * 100}%`,
                        flexShrink: 0,
                        bgcolor: segment.color,
                        transition: "filter 120ms ease",
                        "&:hover": { filter: "brightness(1.08)" },
                      }}
                    />
                  </Tooltip>
                ))}
            </Box>
            <Typography
              className="mono"
              sx={{ width: 52, flexShrink: 0, textAlign: "right" }}
            >
              {row.total.toLocaleString()}
            </Typography>
          </Stack>
        );
      })}
    </Stack>
  );
}
