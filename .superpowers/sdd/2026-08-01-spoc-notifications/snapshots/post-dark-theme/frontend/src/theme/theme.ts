import { createTheme } from "@mui/material/styles";
// Lets the theme carry MuiDataGrid defaults/overrides without a type error.
import type {} from "@mui/x-data-grid/themeAugmentation";
import { ACCENT, COLOR, FONT, RADIUS, SEVERITY_BADGE, SHADOW, TYPE } from "./stitch";

/**
 * The UVM console dark world, expressed as an MUI theme.
 *
 * Every value comes from ./stitch.ts, which now re-exports the dark tokens in ./uvm.ts -
 * this file only maps role tokens onto MUI's slots. The reference renders are
 * /designs/uvm/*.html.
 *
 * This replaced the light "Precision Enterprise Console" scheme. Those tokens are kept in
 * ./precisionConsole.ts; restoring them is a one-line change to ./stitch.ts, which is why
 * nothing here hardcodes a hex value.
 *
 * House style: hairline borders and surface steps instead of shadows, bright fills only
 * where a badge has to carry meaning, and mono with tabular figures for anything a reader
 * scans down a column.
 */

export const theme = createTheme({
  cssVariables: true,
  palette: {
    mode: "dark",
    primary: { main: COLOR.primary, contrastText: COLOR.onPrimary },
    secondary: { main: COLOR.secondary, contrastText: COLOR.onSecondary },
    background: { default: COLOR.background, paper: COLOR.surfaceContainerLowest },
    text: {
      primary: COLOR.onSurface,
      secondary: COLOR.secondary,
      disabled: COLOR.outline,
    },
    divider: COLOR.outlineVariant,
    error: { main: COLOR.error, contrastText: COLOR.onError },
    // The console does have designed hues for these: the same amber/green/blue the
    // severity ramp and the funnel already use, so an Alert never introduces a colour
    // the rest of the screen has not earned.
    warning: { main: SEVERITY_BADGE.high, contrastText: COLOR.onPrimary },
    success: { main: SEVERITY_BADGE.low, contrastText: COLOR.onPrimary },
    info: { main: ACCENT.blue, contrastText: COLOR.onPrimary },
    action: {
      hover: COLOR.surfaceContainerLow,
      selected: COLOR.surfaceContainerHigh,
      disabledBackground: COLOR.surfaceContainer,
    },
  },
  shape: { borderRadius: RADIUS.base },
  typography: {
    fontFamily: FONT.sans,
    // display-sm / headline-sm are the only two "large" steps in the system. h3-h6 stay at
    // body size and separate themselves by weight, which is what keeps the density.
    h1: TYPE.displaySm,
    h2: TYPE.headlineSm,
    h3: { ...TYPE.bodyMd, fontWeight: 600 },
    h4: { ...TYPE.bodyMd, fontWeight: 600 },
    h5: { ...TYPE.bodySm, fontWeight: 600 },
    h6: { ...TYPE.bodySm, fontWeight: 600 },
    subtitle1: { ...TYPE.bodyMd, fontWeight: 500 },
    subtitle2: { ...TYPE.bodySm, fontWeight: 600 },
    body1: TYPE.bodyMd,
    body2: TYPE.bodySm,
    caption: { ...TYPE.bodySm, fontSize: "11px", lineHeight: "16px" },
    overline: TYPE.labelCaps,
    button: { ...TYPE.bodySm, fontWeight: 500, textTransform: "none" },
  },
  components: {
    MuiCssBaseline: {
      styleOverrides: {
        body: { backgroundColor: COLOR.background, color: COLOR.onBackground },
        "::selection": {
          backgroundColor: COLOR.secondaryContainer,
          color: COLOR.onSecondaryContainer,
        },
        // Technical data - IPs, CVEs, hostnames, scores - is set in mono with tabular
        // figures so columns of it line up character for character.
        ".mono": TYPE.dataMono,
        ".mono-bold": TYPE.dataMonoBold,
        ".numeric": { fontVariantNumeric: "tabular-nums" },
        // The dense tables scroll in both axes; a hairline scrollbar keeps that from
        // stealing 15px of data width.
        "*::-webkit-scrollbar": { width: 8, height: 8 },
        "*::-webkit-scrollbar-track": { background: COLOR.surfaceContainerLow },
        "*::-webkit-scrollbar-thumb": {
          background: COLOR.outlineVariant,
          borderRadius: RADIUS.base,
        },
        "*::-webkit-scrollbar-thumb:hover": { background: COLOR.outline },
      },
    },
    MuiPaper: {
      defaultProps: { elevation: 0 },
      styleOverrides: {
        root: { backgroundImage: "none" },
        outlined: { borderColor: COLOR.outlineVariant, boxShadow: SHADOW.card },
      },
    },
    MuiCard: {
      defaultProps: { variant: "outlined" },
      styleOverrides: { root: { backgroundImage: "none" } },
    },
    MuiCardContent: {
      styleOverrides: { root: { padding: 16, "&:last-child": { paddingBottom: 16 } } },
    },
    MuiAppBar: {
      defaultProps: { elevation: 0, color: "default" },
      styleOverrides: {
        root: {
          backgroundColor: COLOR.surfaceContainerLowest,
          backgroundImage: "none",
          borderBottom: `1px solid ${COLOR.outlineVariant}`,
          boxShadow: "none",
        },
      },
    },
    MuiButton: {
      defaultProps: { disableElevation: true, size: "small" },
      styleOverrides: {
        root: { borderRadius: RADIUS.base, minWidth: 0, whiteSpace: "nowrap" },
        // 28px compact / 32px standard, per the design system's button spec.
        sizeSmall: { height: 28, padding: "0 12px", fontSize: 13 },
        sizeMedium: { height: 32, padding: "0 16px", fontSize: 13 },
        // Hover lifts the accent rather than inverting to a light slab, which on a dark
        // ground would read as a flash.
        contained: { fontWeight: 600, "&:hover": { backgroundColor: COLOR.onPrimaryContainer } },
        outlined: {
          borderColor: COLOR.outlineVariant,
          color: COLOR.onSurface,
          backgroundColor: COLOR.surfaceContainerLowest,
          "&:hover": {
            borderColor: COLOR.outlineVariant,
            backgroundColor: COLOR.surfaceContainerLow,
          },
        },
        text: { color: COLOR.secondary, "&:hover": { color: COLOR.primary } },
      },
    },
    MuiIconButton: {
      defaultProps: { size: "small" },
      styleOverrides: {
        root: {
          borderRadius: RADIUS.base,
          color: COLOR.secondary,
          "&:hover": { backgroundColor: COLOR.surfaceContainerLow, color: COLOR.primary },
        },
      },
    },
    MuiTextField: { defaultProps: { size: "small" } },
    MuiFormControl: { defaultProps: { size: "small" } },
    MuiSelect: { defaultProps: { size: "small" } },
    MuiInputLabel: { styleOverrides: { root: { fontSize: 13 } } },
    MuiOutlinedInput: {
      styleOverrides: {
        root: {
          backgroundColor: COLOR.surfaceContainerLowest,
          borderRadius: RADIUS.base,
          fontSize: 13,
          // Focus is a border-colour change to `outline`, never an outer glow.
          "& .MuiOutlinedInput-notchedOutline": { borderColor: COLOR.outlineVariant },
          "&:hover .MuiOutlinedInput-notchedOutline": { borderColor: COLOR.outline },
          "&.Mui-focused .MuiOutlinedInput-notchedOutline": {
            borderColor: COLOR.outline,
            borderWidth: 1,
          },
        },
        inputSizeSmall: { paddingTop: 6, paddingBottom: 6 },
      },
    },
    MuiMenuItem: { styleOverrides: { root: { fontSize: 13, minHeight: 32 } } },
    MuiChip: {
      styleOverrides: {
        root: { borderRadius: RADIUS.sm, fontWeight: 500 },
        sizeSmall: { height: 20, fontSize: 11 },
        outlined: { borderColor: COLOR.outlineVariant, color: COLOR.onSurfaceVariant },
        label: { paddingLeft: 6, paddingRight: 6 },
      },
    },
    MuiTabs: {
      styleOverrides: {
        root: { minHeight: 36 },
        indicator: { height: 2, backgroundColor: COLOR.primary },
      },
    },
    MuiTab: {
      styleOverrides: {
        root: {
          minHeight: 36,
          padding: "0 8px",
          textTransform: "none",
          fontSize: 13,
          fontWeight: 400,
          color: COLOR.secondary,
          "&:hover": { color: COLOR.primary, backgroundColor: COLOR.surfaceContainerLow },
          "&.Mui-selected": { color: COLOR.primary, fontWeight: 600 },
        },
      },
    },
    MuiToggleButtonGroup: {
      styleOverrides: {
        root: {
          backgroundColor: COLOR.surfaceContainerLow,
          border: `1px solid ${COLOR.outlineVariant}`,
          borderRadius: RADIUS.base,
          padding: 2,
          gap: 2,
        },
        grouped: { border: 0, borderRadius: `${RADIUS.sm}px !important` },
      },
    },
    MuiToggleButton: {
      styleOverrides: {
        root: {
          height: 24,
          padding: "0 10px",
          fontSize: 13,
          textTransform: "none",
          color: COLOR.secondary,
          "&:hover": { backgroundColor: "transparent", color: COLOR.primary },
          "&.Mui-selected": {
            backgroundColor: COLOR.surfaceContainerLowest,
            color: COLOR.primary,
            boxShadow: SHADOW.card,
            "&:hover": { backgroundColor: COLOR.surfaceContainerLowest },
          },
        },
      },
    },
    MuiTable: { defaultProps: { size: "small" } },
    MuiTableCell: {
      styleOverrides: {
        root: {
          borderColor: COLOR.outlineVariant,
          padding: "8px",
          fontSize: 13,
          lineHeight: "18px",
        },
        head: {
          ...TYPE.labelCaps,
          color: COLOR.onSurfaceVariant,
          // A step above the panel it sits on, so a sticky header stays distinguishable
          // from the first row when the body scrolls under it.
          backgroundColor: COLOR.surfaceContainerLow,
          whiteSpace: "nowrap",
        },
      },
    },
    MuiTableRow: {
      styleOverrides: {
        root: { "&:hover": { backgroundColor: COLOR.surfaceContainerLow } },
      },
    },
    MuiAlert: {
      defaultProps: { variant: "outlined" },
      styleOverrides: { root: { borderRadius: RADIUS.base, fontSize: 13, padding: "2px 12px" } },
    },
    MuiTooltip: {
      defaultProps: { arrow: true },
      styleOverrides: {
        tooltip: {
          backgroundColor: COLOR.inverseSurface,
          color: COLOR.inverseOnSurface,
          fontSize: 12,
          borderRadius: RADIUS.base,
        },
        arrow: { color: COLOR.inverseSurface },
      },
    },
    MuiDialog: {
      styleOverrides: {
        paper: {
          borderRadius: RADIUS.base,
          border: `1px solid ${COLOR.outlineVariant}`,
          boxShadow: SHADOW.floating,
        },
      },
    },
    MuiDialogTitle: { styleOverrides: { root: TYPE.headlineSm } },
    MuiPopover: {
      styleOverrides: {
        paper: {
          borderRadius: RADIUS.base,
          border: `1px solid ${COLOR.outlineVariant}`,
          boxShadow: SHADOW.floating,
        },
      },
    },
    MuiDivider: { styleOverrides: { root: { borderColor: COLOR.outlineVariant } } },
    MuiLink: { defaultProps: { color: "inherit" } },
    MuiDataGrid: {
      defaultProps: {
        density: "compact",
        disableColumnMenu: true,
        rowHeight: 34,
        columnHeaderHeight: 32,
      },
      styleOverrides: {
        root: {
          border: `1px solid ${COLOR.outlineVariant}`,
          borderRadius: RADIUS.base,
          backgroundColor: COLOR.surfaceContainerLowest,
          "--DataGrid-rowBorderColor": COLOR.outlineVariant,
          // Vertical rules are omitted on purpose: horizontal hairlines only.
          "& .MuiDataGrid-columnSeparator": { display: "none" },
          "& .MuiDataGrid-cell--textRight, & .MuiDataGrid-cell[data-field$='count']": {
            fontVariantNumeric: "tabular-nums",
          },
        },
        columnHeaders: { backgroundColor: COLOR.surfaceContainerLowest },
        columnHeaderTitle: { ...TYPE.labelCaps, color: COLOR.onSurfaceVariant },
        row: { "&:hover": { backgroundColor: COLOR.surfaceContainerLow } },
        cell: {
          fontSize: 13,
          borderColor: COLOR.outlineVariant,
          "&:focus, &:focus-within": { outline: "none" },
        },
        footerContainer: { minHeight: 40, borderColor: COLOR.outlineVariant },
      },
    },
  },
});

/**
 * Severity as a solid badge - white text on a solid fill, as rendered on the
 * Vulnerabilities screen. Re-exported here because half the app already imports it from
 * the theme; the values live in ./stitch.ts with the rest of the tokens.
 */
export const severityColor = SEVERITY_BADGE;
