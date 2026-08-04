/**
 * Design tokens, verbatim from the Stitch design system "Precision Enterprise Console"
 * (Stitch project 6453998210382775110, screens exported to /designs).
 *
 * These are the source of truth for the whole UI. Nothing here is invented: every hex,
 * size and radius is copied out of the design system's DESIGN.md, and the generated
 * screens in /designs/*.html are the reference renders. If a value needs to change,
 * change it in Stitch first, re-export, then update this file - not the other way round.
 */

/** Material-style role tokens exactly as the design system defines them. */
export const COLOR = {
  surface: "#f8f9fa",
  surfaceDim: "#d9dadb",
  surfaceBright: "#f8f9fa",
  surfaceContainerLowest: "#ffffff",
  surfaceContainerLow: "#f3f4f5",
  surfaceContainer: "#edeeef",
  surfaceContainerHigh: "#e7e8e9",
  surfaceContainerHighest: "#e1e3e4",
  onSurface: "#191c1d",
  onSurfaceVariant: "#45464c",
  inverseSurface: "#2e3132",
  inverseOnSurface: "#f0f1f2",
  outline: "#76777d",
  outlineVariant: "#c6c6cd",
  surfaceTint: "#575e70",
  primary: "#000000",
  onPrimary: "#ffffff",
  primaryContainer: "#141b2b",
  onPrimaryContainer: "#7d8497",
  inversePrimary: "#c0c6db",
  secondary: "#555f6d",
  onSecondary: "#ffffff",
  secondaryContainer: "#d6e0f1",
  onSecondaryContainer: "#596372",
  error: "#ba1a1a",
  onError: "#ffffff",
  errorContainer: "#ffdad6",
  onErrorContainer: "#93000a",
  primaryFixed: "#dce2f7",
  primaryFixedDim: "#c0c6db",
  onPrimaryFixed: "#141b2b",
  secondaryFixedDim: "#bdc7d8",
  background: "#f8f9fa",
  onBackground: "#191c1d",
  surfaceVariant: "#e1e3e4",
} as const;

/** 4px-increment spacing scale. `edge` is the page gutter used by every screen. */
export const SPACE = {
  xs: 4,
  sm: 8,
  md: 12,
  lg: 16,
  xl: 24,
  edge: 16,
} as const;

/** ROUND_FOUR: 4px on containers and controls, 2px on the small square badges. */
export const RADIUS = { sm: 2, base: 4, lg: 8, pill: 9999 } as const;

export const FONT = {
  sans: '"Inter", "Segoe UI", Roboto, Helvetica, Arial, sans-serif',
  mono: '"JetBrains Mono", "SFMono-Regular", Consolas, "Liberation Mono", monospace',
} as const;

/**
 * Elevation is expressed as tonal layers plus hairlines; the only shadow in the system is
 * the near-invisible card lift, and a tight one for floating surfaces.
 */
export const SHADOW = {
  card: "0 1px 2px rgba(0,0,0,0.02)",
  floating: "0 4px 4px rgba(0,0,0,0.05)",
} as const;

/**
 * Severity as a solid badge (white text on a solid fill), from the Vulnerabilities screen.
 * Ordinal: one hue, monotone darkness, so rank survives greyscale and CVD.
 */
export const SEVERITY_BADGE: Record<string, string> = {
  critical: "#4b0000",
  high: "#93000a",
  medium: "#596372",
  low: "#76777d",
  info: "#8a8b90",
};

/**
 * Severity as a chart mark, from the Dashboard screen's distribution bars. Lighter than
 * the badge ramp because a 12px track needs less weight than 11px reversed-out text.
 */
export const SEVERITY_MARK: Record<string, string> = {
  critical: "#ba1a1a",
  high: "#d24c4c",
  medium: "#e27c7c",
  low: "#f2aaaa",
  info: "#ffdad6",
};

/** Priority reuses the severity marks at the same rank - same meaning, same colour. */
export const PRIORITY_MARK: Record<string, string> = {
  critical: "#ba1a1a",
  high: "#d24c4c",
  medium: "#e27c7c",
  low: "#f2aaaa",
};

/** Solution status: neutral tonal steps, per the Dashboard's stacked status bar. */
export const SOLUTION_STATUS_MARK: Record<string, string> = {
  solution_available: COLOR.primaryContainer,
  solution_not_available: COLOR.onPrimaryContainer,
  no_response: COLOR.surfaceTint,
};

/** The single neutral mark used for nominal categories (LOB, node type, vendor, ...). */
export const NEUTRAL_MARK = COLOR.onSurfaceVariant;

/** Ordered scales - the order is part of the meaning, so it lives with the tokens. */
export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
export const PRIORITY_ORDER = ["critical", "high", "medium", "low"];

/** Typography steps, named as the design system names them. */
export const TYPE = {
  displaySm: {
    fontFamily: FONT.sans,
    fontSize: "24px",
    lineHeight: "32px",
    fontWeight: 600,
    letterSpacing: "-0.02em",
  },
  headlineSm: {
    fontFamily: FONT.sans,
    fontSize: "18px",
    lineHeight: "24px",
    fontWeight: 600,
    letterSpacing: "-0.01em",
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
    letterSpacing: "0.05em",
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
