import { Box, Stack, Tooltip, Typography } from "@mui/material";
import { ChartEmptyState } from "./ChartCard";
import { humanizeValue, useChartTokens } from "./chartTokens";

export interface ShareSegment {
  key: string;
  count: number;
  color: string;
}

/**
 * Part-to-whole as a single stacked bar, with the legend carrying the numbers.
 *
 * Chosen over a pie/donut deliberately: a pie is only legible at a glance for a handful of
 * segments and is hopeless for comparing close values, and a dashboard of near-identical
 * pies is the classic failure mode. One bar reads as "share of the whole" instantly and
 * degrades gracefully at narrow widths.
 *
 * Segments are separated by a 2px gap in the *surface* colour - never a border drawn around
 * the mark. Identity never rests on colour alone: the legend spells out every segment.
 */
export function ShareBar({
  segments,
  emptyMessage = "Nothing to show yet.",
}: {
  segments: ShareSegment[];
  emptyMessage?: string;
}) {
  const tokens = useChartTokens();
  const total = segments.reduce((sum, segment) => sum + segment.count, 0);
  const visible = segments.filter((segment) => segment.count > 0);

  if (total === 0 || visible.length === 0) {
    return <ChartEmptyState message={emptyMessage} />;
  }

  const pct = (count: number) => (count / total) * 100;

  return (
    <Box>
      <Box
        role="img"
        aria-label={visible
          .map((s) => `${humanizeValue(s.key)}: ${s.count} (${pct(s.count).toFixed(0)}%)`)
          .join(", ")}
        sx={{
          display: "flex",
          width: "100%",
          height: 16,
          borderRadius: "2px",
          overflow: "hidden",
          bgcolor: "background.paper",
        }}
      >
        {visible.map((segment, index) => (
          <Tooltip
            key={segment.key}
            arrow
            title={`${humanizeValue(segment.key)}: ${segment.count.toLocaleString()} (${pct(
              segment.count
            ).toFixed(1)}%)`}
          >
            <Box
              sx={{
                flexGrow: segment.count,
                flexBasis: 0,
                minWidth: 3,
                bgcolor: segment.color,
                // 2px of surface doing the separating, not a stroke.
                ml: index === 0 ? 0 : "2px",
                cursor: "default",
                transition: "filter 120ms ease",
                "&:hover": { filter: "brightness(1.08)" },
              }}
            />
          </Tooltip>
        ))}
      </Box>

      {/* Legend on one line, each entry carrying its own count and share - the numbers are
          never reachable only by hovering the bar. */}
      <Stack
        direction="row"
        flexWrap="wrap"
        useFlexGap
        spacing={3}
        sx={{ mt: 1.5 }}
        component="ul"
        aria-label="Legend"
        style={{ listStyle: "none", padding: 0, margin: 0 }}
      >
        {visible.map((segment) => (
          <Stack
            key={segment.key}
            component="li"
            direction="row"
            alignItems="center"
            spacing={0.75}
          >
            <Box
              aria-hidden
              sx={{
                flexShrink: 0,
                width: 12,
                height: 12,
                borderRadius: "2px",
                bgcolor: segment.color,
              }}
            />
            <Typography variant="body2" color="text.secondary" noWrap>
              {humanizeValue(segment.key)}
            </Typography>
            <Typography className="mono-bold" sx={{ color: tokens.textPrimary }}>
              {segment.count.toLocaleString()} ({pct(segment.count).toFixed(0)}%)
            </Typography>
          </Stack>
        ))}
      </Stack>
    </Box>
  );
}
