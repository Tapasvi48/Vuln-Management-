/**
 * Chart design tokens, resolved against the live MUI theme so no component hardcodes a hex.
 *
 * Every scale here comes from the Stitch design system (src/theme/stitch.ts) - the same
 * values the reference renders in /designs use. Do not hand-edit a hex here: change it in
 * Stitch, re-export, then update stitch.ts.
 */
import { useTheme } from "@mui/material/styles";
import { CATEGORICAL_PALETTE, NEUTRAL_MARK } from "../../theme/chartPalette";
import {
  COLOR,
  PRIORITY_MARK,
  SEVERITY_MARK,
  SOLUTION_STATUS_MARK,
} from "../../theme/stitch";

/** Canonical orders - these scales are ordinal, so the axis order is part of the meaning. */
export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
export const PRIORITY_ORDER = ["critical", "high", "medium", "low"];
export const SOLUTION_STATUS_ORDER = [
  "solution_available",
  "solution_not_available",
  "no_response",
];
export const WORKFLOW_STATUS_ORDER = ["open", "risk_accepted", "remediated"];

/**
 * Severity/priority are ORDINAL (info < low < medium < high < critical), so the design
 * system gives them a one-hue ramp with monotone lightness rather than a rainbow: the
 * reader sees the rank in the colour, it survives greyscale printing, and it is immune to
 * colour-vision deficiency because there is only one hue to confuse.
 */
const SEVERITY_RAMP = ["critical", "high", "medium", "low", "info"].map(
  (key) => SEVERITY_MARK[key]
);
const PRIORITY_RAMP = ["critical", "high", "medium", "low"].map((key) => PRIORITY_MARK[key]);

/**
 * Status palette - fixed, reserved meaning, never themed and never reused as "series 4".
 * These are tonal neutrals, not hues: a status colour always ships beside its own written
 * label (legend, axis tick, or the table view) and never carries meaning alone.
 */
export const STATUS_TOKENS = {
  good: COLOR.primaryContainer,
  warning: COLOR.surfaceTint,
  serious: COLOR.onSecondaryContainer,
  critical: COLOR.error,
  muted: NEUTRAL_MARK,
} as const;

const SOLUTION_STATUS_TOKEN: Record<string, string> = SOLUTION_STATUS_MARK;

const WORKFLOW_STATUS_TOKEN: Record<string, string> = {
  open: STATUS_TOKENS.warning,
  risk_accepted: STATUS_TOKENS.serious,
  remediated: STATUS_TOKENS.good,
};

/** Every dimension the dashboard can split a breakdown by, and how it should be coloured. */
export type StatusDimension =
  | "solution_status"
  | "status"
  | "priority_bucket"
  | "max_severity";

export interface ChartTokens {
  isDark: boolean;
  /** The surface the marks are painted on - also the colour of the 2px stacking gaps. */
  surface: string;
  grid: string;
  axis: string;
  textPrimary: string;
  textSecondary: string;
  /** Fixed-order categorical hues for the current mode. */
  series: string[];
  /** Slot 1 - the single hue every bar of a *nominal* one-series chart wears. */
  primarySeries: string;
  neutral: string;
  severityColor: (key: string) => string;
  priorityColor: (key: string) => string;
  /** Colour for one value of a status dimension, and the canonical order of that dimension. */
  statusColor: (dimension: StatusDimension, key: string) => string;
  statusOrder: (dimension: StatusDimension) => string[];
}

function ordinalColor(order: string[], ramp: string[], key: string, neutral: string): string {
  const index = order.indexOf(key);
  if (index === -1) return neutral;
  return ramp[Math.min(index, ramp.length - 1)];
}

export function useChartTokens(): ChartTokens {
  const theme = useTheme();
  const isDark = theme.palette.mode === "dark";
  const series = CATEGORICAL_PALETTE;
  const neutral = NEUTRAL_MARK;

  const severityColor = (key: string) =>
    ordinalColor(SEVERITY_ORDER, SEVERITY_RAMP, key, neutral);
  // Priority has no "info" step, so it uses the first four steps of the same ramp - the two
  // scales stay visually consistent because they mean the same thing at the same rank.
  const priorityColor = (key: string) =>
    ordinalColor(PRIORITY_ORDER, PRIORITY_RAMP, key, neutral);

  return {
    isDark,
    surface: theme.palette.background.paper,
    grid: theme.palette.divider,
    axis: theme.palette.text.secondary,
    textPrimary: theme.palette.text.primary,
    textSecondary: theme.palette.text.secondary,
    series,
    primarySeries: series[0],
    neutral,
    severityColor,
    priorityColor,
    statusColor: (dimension, key) => {
      switch (dimension) {
        case "solution_status":
          return SOLUTION_STATUS_TOKEN[key] ?? neutral;
        case "status":
          return WORKFLOW_STATUS_TOKEN[key] ?? neutral;
        case "priority_bucket":
          return priorityColor(key);
        case "max_severity":
          return severityColor(key);
        default:
          return neutral;
      }
    },
    statusOrder: (dimension) => {
      switch (dimension) {
        case "solution_status":
          return SOLUTION_STATUS_ORDER;
        case "status":
          return WORKFLOW_STATUS_ORDER;
        case "priority_bucket":
          return PRIORITY_ORDER;
        case "max_severity":
          return SEVERITY_ORDER;
        default:
          return [];
      }
    },
  };
}

/** 1284 -> "1,284"; 12903 -> "12.9K"; 4200000 -> "4.2M". */
export function compactNumber(value: number): string {
  if (Math.abs(value) >= 1_000_000) return `${(value / 1_000_000).toFixed(1)}M`;
  if (Math.abs(value) >= 10_000) return `${(value / 1_000).toFixed(1)}K`;
  return value.toLocaleString();
}

/** "solution_not_available" -> "Solution not available". */
export function humanizeValue(value: string): string {
  const spaced = value.replace(/_/g, " ").trim();
  if (!spaced) return "Unassigned";
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

/**
 * Fold a sorted-descending list down to `max` rows plus a neutral "Other" tail. Never solve
 * "too many categories" by generating more hues.
 */
export function foldTail<T extends { key: string; count: number }>(
  rows: T[],
  max: number
): { key: string; count: number; isOther: boolean }[] {
  const sorted = [...rows].sort((a, b) => b.count - a.count);
  const head = sorted
    .slice(0, max)
    .map((row) => ({ key: row.key, count: row.count, isOther: false }));
  const tail = sorted.slice(max).reduce((sum, row) => sum + row.count, 0);
  return tail > 0 ? [...head, { key: "Other", count: tail, isOther: true }] : head;
}
