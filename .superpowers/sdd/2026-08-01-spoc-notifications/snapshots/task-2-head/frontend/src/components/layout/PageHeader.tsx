import { ReactNode } from "react";
import { Box, Stack, Typography } from "@mui/material";

/**
 * The one page-title treatment. Every page renders this and nothing else as its heading,
 * so the title size, the description colour and the gap before the content are identical
 * everywhere. `actions` sits on the right on desktop and wraps underneath on narrow screens.
 */
export function PageHeader({
  title,
  description,
  actions,
  meta,
}: {
  title: ReactNode;
  description?: ReactNode;
  /** Primary controls for the page (buttons, filters). Right-aligned. */
  actions?: ReactNode;
  /** Small inline adornments next to the title, e.g. a status chip. */
  meta?: ReactNode;
}) {
  return (
    // No margin of its own: every page's root is a <Stack spacing={3}>, so vertical
    // rhythm is owned in exactly one place instead of by each header instance.
    <Box component="header">
      <Stack
        direction={{ xs: "column", sm: "row" }}
        spacing={2}
        // Baseline-aligned with the buttons opposite, as on the reference screens.
        alignItems={{ xs: "stretch", sm: "flex-end" }}
        justifyContent="space-between"
      >
        <Box sx={{ minWidth: 0 }}>
          <Stack direction="row" spacing={1.5} alignItems="center">
            <Typography variant="h1" component="h1">
              {title}
            </Typography>
            {meta}
          </Stack>
          {description && (
            <Typography
              variant="body2"
              color="text.secondary"
              sx={{ mt: 0.5, maxWidth: "76ch" }}
            >
              {description}
            </Typography>
          )}
        </Box>
        {actions && (
          <Stack
            direction="row"
            spacing={1}
            alignItems="center"
            sx={{ flexShrink: 0, flexWrap: "wrap", rowGap: 1 }}
          >
            {actions}
          </Stack>
        )}
      </Stack>
    </Box>
  );
}
