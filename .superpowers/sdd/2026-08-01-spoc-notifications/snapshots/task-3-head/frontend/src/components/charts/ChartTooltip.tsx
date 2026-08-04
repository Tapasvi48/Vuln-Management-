import { Box, Paper, Stack, Typography } from "@mui/material";

export interface TooltipEntry {
  label: string;
  value: number;
  color: string;
}

/**
 * Shared recharts tooltip body.
 *
 * Per the dataviz interaction rules: values lead and labels follow (the reader already has
 * the series and wants the number), series identity is keyed with a short stroke of the
 * series colour rather than a filled box, and the text itself never wears the data colour.
 * Labels arrive from API/CSV data, so they are rendered as React text nodes - never as HTML.
 */
export function ChartTooltip({
  title,
  entries,
  total,
  totalLabel = "Total",
}: {
  title: string;
  entries: TooltipEntry[];
  total?: number;
  totalLabel?: string;
}) {
  return (
    <Paper
      elevation={4}
      sx={{
        px: 1.25,
        py: 1,
        minWidth: 168,
        maxWidth: 280,
        border: "1px solid",
        borderColor: "divider",
        pointerEvents: "none",
      }}
    >
      <Typography variant="caption" color="text.secondary" sx={{ display: "block", mb: 0.5 }}>
        {title}
      </Typography>
      <Stack spacing={0.25}>
        {entries.map((entry) => (
          <Stack
            key={entry.label}
            direction="row"
            alignItems="center"
            justifyContent="space-between"
            spacing={1.5}
          >
            <Stack direction="row" alignItems="center" spacing={0.75} sx={{ minWidth: 0 }}>
              <Box
                aria-hidden
                sx={{
                  flexShrink: 0,
                  width: 12,
                  height: 2,
                  borderRadius: 1,
                  bgcolor: entry.color,
                }}
              />
              <Typography variant="caption" color="text.secondary" noWrap>
                {entry.label}
              </Typography>
            </Stack>
            <Typography
              variant="body2"
              sx={{ fontWeight: 600, fontVariantNumeric: "tabular-nums" }}
            >
              {entry.value.toLocaleString()}
            </Typography>
          </Stack>
        ))}
      </Stack>
      {total !== undefined && entries.length > 1 && (
        <Stack
          direction="row"
          justifyContent="space-between"
          spacing={1.5}
          sx={{ mt: 0.75, pt: 0.75, borderTop: "1px solid", borderColor: "divider" }}
        >
          <Typography variant="caption" color="text.secondary">
            {totalLabel}
          </Typography>
          <Typography
            variant="body2"
            sx={{ fontWeight: 600, fontVariantNumeric: "tabular-nums" }}
          >
            {total.toLocaleString()}
          </Typography>
        </Stack>
      )}
    </Paper>
  );
}
