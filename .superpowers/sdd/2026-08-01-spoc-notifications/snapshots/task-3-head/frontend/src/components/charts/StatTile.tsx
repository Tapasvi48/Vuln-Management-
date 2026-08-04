import { Box, Paper, Stack, Tooltip, Typography } from "@mui/material";
import { compactNumber } from "./chartTokens";

/**
 * Stat tile - the right form when the data is a single headline number, per the dataviz
 * "is it even a chart?" table (a one-bar bar chart is the wrong answer).
 *
 * Contract: label (sentence case, no trailing colon) - value (semibold, auto-compacted) -
 * optional hint. Values use the font's default *proportional* figures: `tabular-nums` makes
 * a number like 121 look loose at display sizes and is reserved for columns that must align.
 *
 * `hero` renders the one number the dashboard leads with, at 48px, in the same sans as
 * everything else. Exactly one hero per view.
 */
export function StatTile({
  label,
  value,
  hint,
  accent,
  hero = false,
  onClick,
}: {
  label: string;
  value: number;
  hint?: string;
  /** Optional mark colour shown as a small rule beside the label - identity, never text colour. */
  accent?: string;
  hero?: boolean;
  onClick?: () => void;
}) {
  const display = compactNumber(value);
  const interactive = onClick !== undefined;

  const body = (
    <Paper
      variant="outlined"
      onClick={onClick}
      sx={{
        p: 2,
        height: "100%",
        borderColor: "divider",
        display: "flex",
        flexDirection: "column",
        justifyContent: "center",
        cursor: interactive ? "pointer" : "default",
        transition: "background-color 120ms ease",
        "&:hover": interactive ? { bgcolor: "action.hover" } : undefined,
      }}
    >
      <Stack direction="row" alignItems="center" spacing={0.75} sx={{ minWidth: 0 }}>
        {accent && (
          <Box
            aria-hidden
            sx={{ flexShrink: 0, width: 12, height: 2, borderRadius: 1, bgcolor: accent }}
          />
        )}
        <Typography variant="body2" color="text.secondary" noWrap title={label}>
          {label}
        </Typography>
      </Stack>
      <Typography
        component="p"
        sx={{
          mt: 0.5,
          fontSize: hero ? 48 : 30,
          lineHeight: 1.1,
          fontWeight: 600,
          letterSpacing: hero ? "-0.02em" : "-0.01em",
        }}
      >
        {display}
      </Typography>
      {hint && (
        <Typography variant="caption" color="text.secondary" sx={{ mt: 0.25 }}>
          {hint}
        </Typography>
      )}
    </Paper>
  );

  // The compacted value is never the only way to read the number.
  return display === value.toLocaleString() ? (
    body
  ) : (
    <Tooltip title={value.toLocaleString()} arrow>
      {body}
    </Tooltip>
  );
}
