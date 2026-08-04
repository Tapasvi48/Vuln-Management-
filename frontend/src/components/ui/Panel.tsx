import { ReactNode } from "react";
import { Box, Paper, Stack, Typography } from "@mui/material";
import { COLOR, SPACE } from "../../theme/stitch";

/**
 * The container every block of content sits in: white surface, 1px hairline, 4px radius,
 * and the near-invisible card lift the design system allows in place of a real shadow.
 *
 * `tag` is the small uppercase provenance marker the Dashboard uses ("FROM INVENTORY") -
 * it belongs on the same baseline as the title, not on a line of its own.
 */
export function Panel({
  title,
  tag,
  subtitle,
  actions,
  children,
  /** While a refetch is in flight the previous render is held at reduced opacity - no
   * skeleton flash, no layout jump. */
  dimmed = false,
  /** Fixed height, for the cards that must line up in a row on the reference screens. */
  height,
  padding = SPACE.lg,
}: {
  title?: ReactNode;
  tag?: string;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  dimmed?: boolean;
  height?: number | string;
  padding?: number;
}) {
  return (
    <Paper
      variant="outlined"
      sx={{
        p: `${padding}px`,
        height: height ?? "100%",
        display: "flex",
        flexDirection: "column",
        gap: `${SPACE.md}px`,
        minWidth: 0,
      }}
    >
      {(title || actions || subtitle) && (
        <Stack
          direction="row"
          alignItems="flex-start"
          justifyContent="space-between"
          spacing={1}
        >
          <Box sx={{ minWidth: 0 }}>
            <Stack direction="row" alignItems="center" spacing={1} sx={{ minWidth: 0 }}>
              {title && (
                <Typography variant="h2" component="h3" noWrap>
                  {title}
                </Typography>
              )}
              {tag && <PanelTag label={tag} />}
            </Stack>
            {subtitle && (
              <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>
                {subtitle}
              </Typography>
            )}
          </Box>
          {actions}
        </Stack>
      )}
      <Box
        sx={{
          flexGrow: 1,
          minWidth: 0,
          minHeight: 0,
          opacity: dimmed ? 0.55 : 1,
          transition: "opacity 150ms ease",
        }}
      >
        {children}
      </Box>
    </Paper>
  );
}

/** 11px uppercase marker on a tonal chip - provenance, never a status. */
export function PanelTag({ label }: { label: string }) {
  return (
    <Box
      component="span"
      sx={{
        typography: "overline",
        color: "text.secondary",
        bgcolor: COLOR.surfaceContainerHigh,
        px: 0.75,
        py: "1px",
        borderRadius: "2px",
        whiteSpace: "nowrap",
      }}
    >
      {label}
    </Box>
  );
}

export function PanelEmptyState({ message }: { message: string }) {
  return (
    <Box
      sx={{
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        minHeight: 120,
        px: 2,
        textAlign: "center",
      }}
    >
      <Typography variant="body2" color="text.secondary">
        {message}
      </Typography>
    </Box>
  );
}
