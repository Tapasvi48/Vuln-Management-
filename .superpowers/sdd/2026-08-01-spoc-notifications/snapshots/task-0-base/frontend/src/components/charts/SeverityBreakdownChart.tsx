import type { CountBucket } from "../../api/client";
import { ChartEmptyState } from "./ChartCard";
import { RankedBarChart } from "./RankedBarChart";
import { SEVERITY_ORDER, useChartTokens } from "./chartTokens";

/**
 * Severity distribution.
 *
 * Severity is an ORDINAL scale, so rows keep their canonical critical -> info order (never
 * re-sorted by count, which would destroy the reading) and the bars wear a one-hue ramp
 * whose lightness carries the rank. See chartTokens.ts for the validator run behind the ramp.
 */
export function SeverityBreakdownChart({ data }: { data: CountBucket[] }) {
  const tokens = useChartTokens();
  const byKey = new Map(data.map((bucket) => [bucket.key, bucket.count]));
  const rows = SEVERITY_ORDER.filter((key) => byKey.has(key)).map((key) => ({
    key,
    count: byKey.get(key) ?? 0,
    color: tokens.severityColor(key),
  }));

  if (rows.length === 0) {
    return <ChartEmptyState message="No vulnerability groups yet - upload a scan to populate this." />;
  }
  return <RankedBarChart rows={rows} yAxisWidth={72} />;
}
