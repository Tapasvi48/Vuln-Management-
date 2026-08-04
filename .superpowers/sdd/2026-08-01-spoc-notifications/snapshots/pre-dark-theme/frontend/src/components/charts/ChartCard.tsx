import { ReactNode } from "react";
import { Box, IconButton, Paper, Stack, Tooltip, Typography } from "@mui/material";
import InfoOutlinedIcon from "@mui/icons-material/InfoOutlined";

/**
 * The shell every chart on the dashboard sits in: hairline card, title, optional subtitle,
 * an optional help affordance, and a right-aligned slot for per-card view toggles.
 *
 * Note the height contract: `minHeight` grows with content rather than a fixed height, so an
 * x-axis band can never be cropped into a nested scrollbar (a dataviz anti-pattern).
 */
export function ChartCard({
  title,
  subtitle,
  help,
  actions,
  children,
  /** While a refetch is in flight we hold the previous render at reduced opacity - no
   * skeleton flash, no layout jump. */
  dimmed = false,
}: {
  title: string;
  subtitle?: string;
  help?: string;
  actions?: ReactNode;
  children: ReactNode;
  dimmed?: boolean;
}) {
  return (
    <Paper
      variant="outlined"
      sx={{
        p: "16px",
        height: "100%",
        display: "flex",
        flexDirection: "column",
        borderColor: "divider",
      }}
    >
      <Stack
        direction="row"
        alignItems="flex-start"
        justifyContent="space-between"
        spacing={1}
        sx={{ mb: subtitle ? 0.25 : 1 }}
      >
        <Stack direction="row" alignItems="center" spacing={0.5} sx={{ minWidth: 0 }}>
          <Typography variant="h2" component="h3" noWrap title={title}>
            {title}
          </Typography>
          {help && (
            <Tooltip title={help} arrow enterTouchDelay={0}>
              <IconButton
                size="small"
                aria-label={`About ${title}`}
                sx={{ color: "text.secondary" }}
              >
                <InfoOutlinedIcon sx={{ fontSize: 16 }} />
              </IconButton>
            </Tooltip>
          )}
        </Stack>
        {actions}
      </Stack>
      {subtitle && (
        <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
          {subtitle}
        </Typography>
      )}
      <Box
        sx={{
          flexGrow: 1,
          minWidth: 0,
          opacity: dimmed ? 0.55 : 1,
          transition: "opacity 150ms ease",
        }}
      >
        {children}
      </Box>
    </Paper>
  );
}

export function ChartEmptyState({ message }: { message: string }) {
  return (
    <Box
      sx={{
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        minHeight: 160,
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
