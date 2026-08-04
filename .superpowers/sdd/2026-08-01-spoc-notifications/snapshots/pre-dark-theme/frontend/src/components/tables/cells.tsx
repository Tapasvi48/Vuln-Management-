import { Box, Chip, Stack, Tooltip, Typography } from "@mui/material";
import {
  PriorityBadge,
  RiskScore,
  SeverityBadge,
  SolutionStatusBadge,
  StatusBadge,
} from "../ui/Badges";
import { SEVERITY_BADGE } from "../../theme/stitch";

export const EMPTY = "—";

/** The deterministic 0-100 weighted score, as a tabular number over a proportional bar.
 *
 * The bar is what makes a column of scores scannable: 68 vs 74 is a hard read as digits alone
 * but obvious as two bar lengths. Colour tracks the bucket the score falls in rather than the
 * score itself, so the bar agrees with the Priority pill on the same row instead of implying a
 * second, contradictory severity scale.
 *
 * Null is expected and meaningful - it marks a group scored before the weighted scorer existed,
 * or one an SOP rule set outright in "override" mode - so it renders as an em dash, not 0. */
export function RiskScoreCell({
  value,
  bucket,
}: {
  value: unknown;
  bucket?: string | null;
}) {
  return (
    <RiskScore
      value={value == null || value === "" ? null : Number(value)}
      bucket={bucket}
    />
  );
}

/** Which tier actually set the bucket. Deliberately quiet: it explains the Priority pill
 *  beside it rather than competing with it for attention. */
export function PrioritySourceCell({
  value,
  labels,
}: {
  value: unknown;
  labels: Record<string, string>;
}) {
  const source = value == null ? "" : String(value);
  if (!source) return <>{EMPTY}</>;
  return (
    <Typography variant="caption" color="text.secondary" noWrap>
      {labels[source] ?? source.replace(/_/g, " ")}
    </Typography>
  );
}

/** A value that must never grow the row: one line, ellipsis, full text on hover.
 *
 * Plugin Output / Description / Steps to Remediate run to thousands of characters. The grid
 * has a fixed row height, so the only way these are readable is truncate-plus-reveal: the
 * tooltip for a glance, the row detail drawer for the whole thing. */
export function LongTextCell({ value }: { value: unknown }) {
  const text = value == null || value === "" ? "" : String(value);
  if (!text) return <Typography variant="body2" color="text.disabled">{EMPTY}</Typography>;
  return (
    <Tooltip
      title={<Box sx={{ whiteSpace: "pre-wrap", maxHeight: 320, overflow: "auto" }}>{text}</Box>}
      slotProps={{ tooltip: { sx: { maxWidth: 520 } } }}
    >
      <Box
        sx={{
          overflow: "hidden",
          textOverflow: "ellipsis",
          whiteSpace: "nowrap",
          width: "100%",
          fontSize: "0.8125rem",
        }}
      >
        {text}
      </Box>
    </Tooltip>
  );
}

/** Short text that may still be null - keeps the em-dash treatment consistent. */
export function TextCell({ value }: { value: unknown }) {
  if (value == null || value === "") {
    return <Typography variant="body2" color="text.disabled">{EMPTY}</Typography>;
  }
  return <>{String(value)}</>;
}

export function SeverityCell({ value }: { value: unknown }) {
  if (!value) return <TextCell value={value} />;
  return <SeverityBadge value={String(value)} />;
}

export function PriorityCell({ value }: { value: unknown }) {
  return <PriorityBadge value={value ? String(value) : null} />;
}

export function SolutionStatusCell({ value }: { value: unknown }) {
  if (!value) return <TextCell value={value} />;
  return <SolutionStatusBadge value={String(value)} />;
}

export function BoolCell({ value }: { value: unknown }) {
  if (value == null) return <TextCell value={null} />;
  return (
    <Chip
      label={value ? "yes" : "no"}
      size="small"
      variant="outlined"
      color={value ? "warning" : "default"}
    />
  );
}

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

export function SeverityCountsCell({ value }: { value: unknown }) {
  const counts = (Array.isArray(value) ? value : []) as { key: string; count: number }[];
  if (counts.length === 0) return <TextCell value={null} />;
  return (
    <Stack direction="row" spacing={0.5}>
      {[...counts]
        .sort((a, b) => SEVERITY_ORDER.indexOf(a.key) - SEVERITY_ORDER.indexOf(b.key))
        .map((c) => (
          <StatusBadge
            key={c.key}
            label={`${c.key.slice(0, 1).toUpperCase()} ${c.count}`}
            title={`${c.key}: ${c.count}`}
            color={SEVERITY_BADGE[c.key] ?? "#76777d"}
          />
        ))}
    </Stack>
  );
}
