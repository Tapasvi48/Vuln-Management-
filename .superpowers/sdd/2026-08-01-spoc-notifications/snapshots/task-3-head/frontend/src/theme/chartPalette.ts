/**
 * Chart and badge colours, all derived from the Stitch design system (see ./stitch.ts).
 *
 * The design brief is explicit that colour is functional only: severity and priority get an
 * ordinal one-hue ramp, status gets reserved neutrals, and everything nominal (LOB, node
 * type, vendor) is painted in a single neutral so no reader mistakes "different colour" for
 * "different meaning".
 */
import {
  COLOR,
  NEUTRAL_MARK as STITCH_NEUTRAL,
  PRIORITY_MARK,
  SEVERITY_BADGE,
  SEVERITY_MARK,
  SOLUTION_STATUS_MARK,
} from "./stitch";

/** Nominal categories are one neutral hue, never a rainbow. */
export const NEUTRAL_MARK = STITCH_NEUTRAL;

/**
 * Kept for the rare chart that genuinely needs to tell apart more than one *identity*
 * series at once. Ordered, never reassigned per filter. Everything on the dashboard uses
 * NEUTRAL_MARK instead - reach for this only when two identities share one chart.
 */
export const CATEGORICAL_PALETTE = [
  COLOR.onSurfaceVariant,
  COLOR.surfaceTint,
  COLOR.onSecondaryContainer,
  COLOR.outline,
  COLOR.primaryContainer,
  COLOR.onPrimaryContainer,
  COLOR.secondaryFixedDim,
  COLOR.outlineVariant,
];

/** Light-only system, so the "dark" palette is the same list. */
export const CATEGORICAL_PALETTE_DARK = CATEGORICAL_PALETTE;

export function categoricalColor(index: number): string {
  return CATEGORICAL_PALETTE[index % CATEGORICAL_PALETTE.length];
}

/** Chart marks (12-16px bars): the lighter ramp from the Dashboard screen. */
export const SEVERITY_MARK_COLOR = SEVERITY_MARK;
export const PRIORITY_MARK_COLOR = PRIORITY_MARK;
export const SOLUTION_STATUS_MARK_COLOR = SOLUTION_STATUS_MARK;

/**
 * Badge fills (11px uppercase, white text): the darker solid ramp from the Vulnerabilities
 * screen. Priority pills wear the same fills as severity at the same rank, so a row's pill
 * and its risk bar never imply two different scales.
 */
export const PRIORITY_BUCKET_COLOR: Record<string, string> = {
  critical: SEVERITY_BADGE.critical,
  high: SEVERITY_BADGE.high,
  medium: SEVERITY_BADGE.medium,
  low: SEVERITY_BADGE.low,
};

/** Status as a badge - solid fills that clear 4.5:1 against the white text they carry. */
export const SOLUTION_STATUS_COLOR: Record<string, string> = {
  solution_available: COLOR.primaryContainer,
  solution_not_available: "#93000a",
  no_response: COLOR.outline,
};
