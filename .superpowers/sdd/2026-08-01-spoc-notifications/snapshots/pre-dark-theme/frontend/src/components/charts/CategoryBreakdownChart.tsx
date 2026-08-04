import type { CountBucket } from "../../api/client";
import { ChartEmptyState } from "./ChartCard";
import { RankedBarChart } from "./RankedBarChart";
import { foldTail, useChartTokens } from "./chartTokens";

const MAX_ROWS = 8;

/**
 * Ranked breakdown of one *nominal* dimension - LOB, node type, owner, an OEM, a template
 * field value. Sorted high -> low, tail folded into a neutral "Other".
 *
 * Colour note: every bar wears slot 1. Nominal categories have no order, so painting each bar
 * a different hue would spend the identity channel re-encoding what the bar length already
 * shows - a dataviz anti-pattern ("a value-ramp on nominal categories"). Pass `colorFor` only
 * when the values genuinely mean something (a status, a severity), not for identity.
 */
export function CategoryBreakdownChart({
  data,
  colorFor,
  maxRows = MAX_ROWS,
  yAxisWidth = 128,
  emptyMessage = "Nothing to break down yet.",
}: {
  data: CountBucket[];
  colorFor?: (key: string) => string | undefined;
  maxRows?: number;
  yAxisWidth?: number;
  emptyMessage?: string;
}) {
  const tokens = useChartTokens();
  const folded = foldTail(data, maxRows);
  const rows = folded.map((row) => ({
    key: row.key,
    count: row.count,
    color: row.isOther ? tokens.neutral : colorFor?.(row.key) ?? tokens.primarySeries,
  }));

  if (rows.length === 0) return <ChartEmptyState message={emptyMessage} />;
  return <RankedBarChart rows={rows} yAxisWidth={yAxisWidth} />;
}
