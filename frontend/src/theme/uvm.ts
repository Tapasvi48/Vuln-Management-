/**
 * UVM console — dark design tokens.
 *
 * This replaces the light "Precision Enterprise Console" palette as the app's visual
 * world. The original tokens are preserved verbatim in ./precisionConsole.ts; nothing
 * imports them, they are kept so the previous look can be recovered without a rebuild.
 *
 * Export names are deliberately identical to the old module's, and ./stitch.ts simply
 * re-exports this file. That is what lets a dozen pages that already
 * `import { COLOR, SPACE } from "../theme/stitch"` go dark without being edited.
 *
 * The reference renders are /designs/uvm/*.html.
 *
 * One pairing is load-bearing: StatusBadge (components/ui/Badges.tsx) draws
 * `COLOR.onPrimary` text on a solid severity fill. So `onPrimary` is near-black and every
 * badge fill is bright enough to carry dark text — including `info`, which is why it is a
 * light slate rather than the dark grey it looks like elsewhere in the UI.
 */

/** Material-style role tokens, mapped onto the dark console surfaces. */
export const COLOR = {
  // Surfaces climb from the page background up to the most raised control.
  surface: "#0b0e14",
  surfaceDim: "#0d1118",
  surfaceBright: "#1e2534",
  surfaceContainerLowest: "#121722",
  surfaceContainerLow: "#171d2a",
  surfaceContainer: "#1e2534",
  surfaceContainerHigh: "#242c3d",
  surfaceContainerHighest: "#2b3446",

  onSurface: "#eef1f6",
  onSurfaceVariant: "#98a1b0",
  inverseSurface: "#e7e8e9",
  inverseOnSurface: "#191c1d",

  outline: "#4b5057",
  outlineVariant: "#222a38",
  surfaceTint: "#7aa2f7",

  // A calm blue is the product accent: the rail mark, primary actions, focus. Green stays "good".
  primary: "#7aa2f7",
  onPrimary: "#0b1220",
  primaryContainer: "#26375f",
  onPrimaryContainer: "#c9d8fb",
  inversePrimary: "#1c6f52",

  secondary: "#a4a9b0",
  onSecondary: "#0a0b0d",
  secondaryContainer: "#2a2e34",
  onSecondaryContainer: "#d5d8dd",

  error: "#e5644e",
  onError: "#ffffff",
  errorContainer: "#4a1109",
  onErrorContainer: "#fca5a5",

  primaryFixed: "#1c6f52",
  primaryFixedDim: "#0f4433",
  onPrimaryFixed: "#a7f3d0",
  secondaryFixedDim: "#2a2e34",

  background: "#0b0e14",
  onBackground: "#f2f3f5",
  surfaceVariant: "#1e2534",
} as const;

/** 4px-increment spacing scale. `edge` is the page gutter used by every screen. */
export const SPACE = {
  xs: 4,
  sm: 8,
  md: 12,
  lg: 16,
  xl: 24,
  edge: 20,
} as const;

/** Rounder than the light system: the console uses 10px panels and pill controls. */
export const RADIUS = { sm: 6, base: 10, lg: 14, pill: 9999 } as const;

export const FONT = {
  sans: '-apple-system, "Segoe UI Variable Text", "Segoe UI", Inter, system-ui, sans-serif',
  mono: '"SF Mono", ui-monospace, "Cascadia Mono", "Segoe UI Mono", Menlo, Consolas, monospace',
} as const;

/**
 * On a dark ground, elevation reads through the surface step and a hairline, not through
 * a shadow. Only genuinely floating surfaces get one, and it is neutral — never a
 * coloured halo.
 */
export const SHADOW = {
  card: "none",
  floating: "0 12px 32px -12px rgba(0,0,0,0.72)",
} as const;

/**
 * Severity as a solid badge. Bright fills carrying dark text, as rendered on the
 * Vulnerabilities screen. `info` is a light slate rather than a dark grey specifically so
 * StatusBadge's dark label stays readable on it.
 */
export const SEVERITY_BADGE: Record<string, string> = {
  critical: "#e5644e",
  high: "#f59e0b",
  medium: "#eab308",
  low: "#5fae86",
  info: "#94a3b8",
};

/**
 * Severity as a chart mark. Slightly deeper than the badge ramp: a 12px track on a dark
 * ground needs less luminance than a pill that has to carry text.
 */
export const SEVERITY_MARK: Record<string, string> = {
  critical: "#e5644e",
  high: "#f97316",
  medium: "#eab308",
  low: "#5fae86",
  info: "#64748b",
};

/** Priority reuses the severity marks at the same rank - same meaning, same colour. */
export const PRIORITY_MARK: Record<string, string> = {
  critical: "#e5644e",
  high: "#f97316",
  medium: "#eab308",
  low: "#5fae86",
};

/**
 * Solution status, in the order the LOB meter draws them: fixable, stuck, done.
 * Green/red/grey rather than tonal steps — this axis is a judgement, not a magnitude.
 */
export const SOLUTION_STATUS_MARK: Record<string, string> = {
  solution_available: "#5fae86",
  solution_not_available: "#e5644e",
  resolved: "#3f4650",
};

/** The single neutral mark used for nominal categories (LOB, node type, vendor, ...). */
export const NEUTRAL_MARK = COLOR.onSurfaceVariant;

/** Ordered scales - the order is part of the meaning, so it lives with the tokens. */
export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
export const PRIORITY_ORDER = ["critical", "high", "medium", "low"];

/** Typography steps. Sizes carry a real ratio between them, not 1px nudges. */
export const TYPE = {
  displaySm: {
    fontFamily: FONT.sans,
    fontSize: "30px",
    lineHeight: "36px",
    fontWeight: 600,
    letterSpacing: "-0.03em",
  },
  headlineSm: {
    fontFamily: FONT.sans,
    fontSize: "19px",
    lineHeight: "26px",
    fontWeight: 600,
    letterSpacing: "-0.015em",
  },
  bodyMd: {
    fontFamily: FONT.sans,
    fontSize: "14px",
    lineHeight: "20px",
    fontWeight: 400,
    letterSpacing: "0em",
  },
  bodySm: {
    fontFamily: FONT.sans,
    fontSize: "13px",
    lineHeight: "18px",
    fontWeight: 400,
    letterSpacing: "0em",
  },
  labelCaps: {
    fontFamily: FONT.sans,
    fontSize: "11px",
    lineHeight: "16px",
    fontWeight: 600,
    letterSpacing: "0.08em",
    textTransform: "uppercase" as const,
  },
  dataMono: {
    fontFamily: FONT.mono,
    fontSize: "13px",
    lineHeight: "18px",
    fontWeight: 400,
    fontVariantNumeric: "tabular-nums",
  },
  dataMonoBold: {
    fontFamily: FONT.mono,
    fontSize: "12px",
    lineHeight: "16px",
    fontWeight: 600,
    fontVariantNumeric: "tabular-nums",
  },
} as const;

/**
 * Pick readable ink for text sitting on a solid fill.
 *
 * The dark world made this necessary. The old badge ramp was uniformly dark, so every
 * call site could hardcode white and be right. The console's fills run from a deep red to
 * a bright yellow, and white on `#eab308` is around 1.9:1 — unreadable. Rather than audit
 * each pill by eye, callers ask for the ink and get near-black or white by luminance.
 *
 * Uses the WCAG relative-luminance formula. The 0.35 split is chosen against this exact
 * ramp: yellow (~0.51), amber (~0.47), green (~0.44) and the info slate (~0.36) take dark
 * ink, while critical red (~0.19) and every container tone keep white — which is also how
 * the reference renders draw them.
 */
export function badgeInk(background: string): string {
  const hex = background.replace("#", "");
  const full =
    hex.length === 3
      ? hex
          .split("")
          .map((c) => c + c)
          .join("")
      : hex;
  if (full.length !== 6) return "#ffffff";

  const channel = (offset: number) => {
    const srgb = parseInt(full.slice(offset, offset + 2), 16) / 255;
    return srgb <= 0.03928 ? srgb / 12.92 : ((srgb + 0.055) / 1.055) ** 2.4;
  };
  const luminance = 0.2126 * channel(0) + 0.7152 * channel(2) + 0.0722 * channel(4);
  return luminance > 0.35 ? COLOR.onPrimary : "#ffffff";
}

/** Accents the console uses beyond the role tokens — funnel, chips, graph nodes. */
export const ACCENT = {
  green: "#34d399",
  blue: "#60a5fa",
  pink: "#ec4899",
  purple: "#a78bfa",
  teal: "#5eead4",
  amber: "#f59e0b",
} as const;
