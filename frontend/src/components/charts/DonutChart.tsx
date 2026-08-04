import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import { Box, Stack, Typography } from "@mui/material";
import { ChartTooltip } from "./ChartTooltip";
import { ChartEmptyState } from "./ChartCard";
import { humanizeValue, useChartTokens } from "./chartTokens";

export interface DonutSlice {
  key: string;
  count: number;
  color: string;
}

/**
 * Part-to-whole donut: "what is the open work made of".
 *
 * A donut is the right form here and almost nowhere else on this platform. It is only
 * defensible when the slices are a genuine whole (they sum to the headline), there are at
 * most a handful of them, and the exact per-slice magnitude is available in text - all three
 * hold for a severity or status mix. Comparing categories that are *not* a whole is a bar
 * chart's job; see RankedBarChart.
 *
 * Consequences of that reading, made explicit in the markup:
 *  - the hole is not decoration, it carries the total the slices add up to;
 *  - arcs are never labelled in place (labels collide on thin slices at small sizes) - every
 *    slice is direct-labelled with its count AND share in the legend beside the ring, so
 *    identity never depends on telling two arcs apart by colour;
 *  - segments are separated by a 2px ring in the surface colour, so adjacent arcs read as
 *    two marks rather than one blended band.
 */
export function DonutChart({
  slices,
  total,
  totalLabel,
  emptyMessage = "Nothing to show yet.",
  size = 168,
  keepEmptySlices = false,
}: {
  slices: DonutSlice[];
  /** The number in the hole. Defaults to the sum of the slices, which is the honest total. */
  total?: number;
  totalLabel: string;
  emptyMessage?: string;
  size?: number;
  /**
   * Keep zero-count slices in the legend (they still draw no arc). Worth it for a ring with
   * a fixed, small set of states - "Remediated 0" is a fact worth reading, whereas dropping
   * the row leaves the reader unsure the state was even measured. Off by default, because a
   * severity ring with fifteen empty buckets is just noise.
   */
  keepEmptySlices?: boolean;
}) {
  const tokens = useChartTokens();
  const drawn = slices.filter((s) => s.count > 0);
  const rows = keepEmptySlices ? slices : drawn;
  const sum = drawn.reduce((n, s) => n + s.count, 0);
  const headline = total ?? sum;

  if (drawn.length === 0) return <ChartEmptyState message={emptyMessage} />;

  const share = (count: number) => (sum === 0 ? 0 : Math.round((count / sum) * 100));

  return (
    <Stack
      direction={{ xs: "column", sm: "row" }}
      spacing={2.5}
      alignItems="center"
      sx={{ width: "100%" }}
    >
      <Box sx={{ position: "relative", width: size, height: size, flexShrink: 0 }}>
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie
              data={drawn}
              dataKey="count"
              nameKey="key"
              innerRadius="62%"
              outerRadius="100%"
              startAngle={90}
              endAngle={-270}
              stroke={tokens.surface}
              strokeWidth={2}
              isAnimationActive={false}
            >
              {drawn.map((row) => (
                <Cell key={row.key} fill={row.color} />
              ))}
            </Pie>
            <Tooltip
              content={({ active, payload }) => {
                if (!active || !payload?.length) return null;
                const row = payload[0].payload as DonutSlice;
                return (
                  <ChartTooltip
                    title={`${humanizeValue(row.key)} — ${share(row.count)}% of ${totalLabel}`}
                    entries={[{ label: totalLabel, value: row.count, color: row.color }]}
                  />
                );
              }}
            />
          </PieChart>
        </ResponsiveContainer>
        {/* The hole carries the total; without it a donut is a pie with a bite taken out. */}
        <Box
          sx={{
            position: "absolute",
            inset: 0,
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            justifyContent: "center",
            pointerEvents: "none",
            textAlign: "center",
            px: 1,
          }}
        >
          <Typography
            sx={{
              fontSize: 26,
              fontWeight: 600,
              letterSpacing: "-.025em",
              lineHeight: 1.1,
              fontVariantNumeric: "tabular-nums",
              color: tokens.textPrimary,
            }}
          >
            {headline.toLocaleString()}
          </Typography>
          <Typography sx={{ fontSize: 11, color: tokens.textSecondary, mt: 0.25 }}>
            {totalLabel}
          </Typography>
        </Box>
      </Box>

      <Stack spacing={0.75} sx={{ minWidth: 0, flexGrow: 1, width: "100%" }} component="ul">
        {rows.map((row) => (
          <Stack
            key={row.key}
            component="li"
            direction="row"
            alignItems="center"
            spacing={1}
            sx={{ listStyle: "none", minWidth: 0 }}
          >
            <Box
              aria-hidden
              sx={{
                width: 9,
                height: 9,
                borderRadius: "2px",
                bgcolor: row.color,
                flexShrink: 0,
              }}
            />
            <Typography
              noWrap
              sx={{ fontSize: 12.5, color: tokens.textPrimary, minWidth: 0, flexGrow: 1 }}
              title={humanizeValue(row.key)}
            >
              {humanizeValue(row.key)}
            </Typography>
            <Typography
              sx={{
                fontSize: 12.5,
                color: tokens.textPrimary,
                fontVariantNumeric: "tabular-nums",
              }}
            >
              {row.count.toLocaleString()}
            </Typography>
            <Typography
              sx={{
                fontSize: 11.5,
                color: tokens.textSecondary,
                fontVariantNumeric: "tabular-nums",
                width: 34,
                textAlign: "right",
              }}
            >
              {share(row.count)}%
            </Typography>
          </Stack>
        ))}
      </Stack>
    </Stack>
  );
}
