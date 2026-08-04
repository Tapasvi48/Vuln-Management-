import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  LabelList,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { ChartTooltip } from "./ChartTooltip";
import { humanizeValue, useChartTokens } from "./chartTokens";

export interface RankedBarRow {
  key: string;
  count: number;
  /** Colour override; when omitted every bar wears slot 1 (a nominal series has one colour). */
  color?: string;
}

const ROW_HEIGHT = 30;
const AXIS_BAND = 34;

/**
 * Horizontal bar chart for "compare magnitude across named categories".
 *
 * Horizontal (not columns) because these categories carry long, human names - owner emails,
 * OEM vendors, LOB names - which would need rotated tick labels on a column chart.
 *
 * Mark specs, per the dataviz reference: bars capped at 22px (never filling the band), a 4px
 * rounded data-end square at the baseline, hairline *solid* gridlines one step off the
 * surface, and axis text in the muted ink token rather than the data colour. Every bar is
 * direct-labelled at its tip, which is also the relief channel for the palette's sub-3:1
 * light-mode hues.
 */
export function RankedBarChart({
  rows,
  valueLabel = "Vulnerability groups",
  yAxisWidth = 128,
}: {
  rows: RankedBarRow[];
  valueLabel?: string;
  yAxisWidth?: number;
}) {
  const tokens = useChartTokens();
  const height = Math.max(rows.length * ROW_HEIGHT + AXIS_BAND, 140);
  const max = rows.reduce((m, row) => Math.max(m, row.count), 0);

  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart
        data={rows}
        layout="vertical"
        margin={{ top: 4, right: 44, bottom: 0, left: 0 }}
        barCategoryGap="28%"
      >
        {/* Hairline, solid, one step off the surface - never dashed. */}
        <CartesianGrid horizontal={false} stroke={tokens.grid} />
        <XAxis
          type="number"
          allowDecimals={false}
          domain={[0, Math.max(max, 1)]}
          stroke={tokens.grid}
          tick={{ fill: tokens.axis, fontSize: 12 }}
          tickLine={false}
        />
        <YAxis
          type="category"
          dataKey="key"
          width={yAxisWidth}
          stroke={tokens.grid}
          tick={{ fill: tokens.axis, fontSize: 12 }}
          tickLine={false}
          axisLine={{ stroke: tokens.grid }}
          tickFormatter={humanizeValue}
        />
        <Tooltip
          cursor={{ fill: tokens.grid, fillOpacity: 0.35 }}
          content={({ active, payload }) => {
            if (!active || !payload?.length) return null;
            const row = payload[0].payload as RankedBarRow;
            return (
              <ChartTooltip
                title={humanizeValue(row.key)}
                entries={[
                  {
                    label: valueLabel,
                    value: row.count,
                    color: row.color ?? tokens.primarySeries,
                  },
                ]}
              />
            );
          }}
        />
        <Bar dataKey="count" radius={[0, 4, 4, 0]} maxBarSize={22} isAnimationActive={false}>
          {rows.map((row) => (
            <Cell key={row.key} fill={row.color ?? tokens.primarySeries} />
          ))}
          <LabelList
            dataKey="count"
            position="right"
            offset={8}
            fill={tokens.textSecondary}
            fontSize={12}
            formatter={(value: number) => value.toLocaleString()}
          />
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}
