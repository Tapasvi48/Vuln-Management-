import { Paper, Tooltip, Typography } from "@mui/material";
import { SPACE } from "../../theme/stitch";
import { compactNumber } from "../charts/chartTokens";

/**
 * The KPI tile from the Dashboard header row: label on top in secondary, the number
 * bottom-aligned at display-sm, 96px tall so five of them make one clean band.
 *
 * A single headline number is a stat tile, never a one-bar bar chart. `accent` is for the
 * one number that is itself an alarm (Critical) - everything else stays in ink.
 */
export function KpiTile({
  label,
  value,
  accent,
  onClick,
}: {
  label: string;
  value: number;
  /** Text colour for the value. Reserve for genuinely alarming counts. */
  accent?: string;
  onClick?: () => void;
}) {
  const display = compactNumber(value);
  const interactive = onClick !== undefined;

  const tile = (
    <Paper
      variant="outlined"
      onClick={onClick}
      sx={{
        p: `${SPACE.lg}px`,
        height: 96,
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
        cursor: interactive ? "pointer" : "default",
        transition: "background-color 120ms ease",
        "&:hover": interactive ? { bgcolor: "action.hover" } : undefined,
      }}
    >
      <Typography variant="body2" color="text.secondary" noWrap title={label}>
        {label}
      </Typography>
      <Typography variant="h1" component="p" sx={{ color: accent, lineHeight: 1 }}>
        {display}
      </Typography>
    </Paper>
  );

  // The compacted value is never the only way to read the number.
  return display === value.toLocaleString() ? (
    tile
  ) : (
    <Tooltip title={value.toLocaleString()}>{tile}</Tooltip>
  );
}
