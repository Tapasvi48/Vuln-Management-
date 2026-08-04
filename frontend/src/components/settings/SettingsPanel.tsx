import { ReactNode } from "react";
import { Alert, Box, Button, Divider, Paper, Stack, Typography } from "@mui/material";
import { UseMutationResult } from "@tanstack/react-query";

/** One setting, one panel: heading, help text, controls, and its own save state.
 *
 * Every concern on a settings page saves independently - a failed Ollama URL must not block
 * saving node-type weights, and a success message must name the thing that was actually
 * saved. That is the whole reason the settings pages are split into panels, not one form.
 *
 * This is the single panel component for all of /settings/* (it replaced the near-identical
 * local `SectionCard` that used to live in ScoringWeightsPage). It carries no outer margin -
 * pages stack panels with `<Stack spacing={3}>` so the rhythm is owned in one place. */
export function SettingsPanel({
  title,
  description,
  children,
  actions,
  headerAction,
}: {
  title: string;
  description?: ReactNode;
  children: ReactNode;
  /** Footer controls, normally a <SaveRow />. */
  actions?: ReactNode;
  /** Control pinned to the top-right of the panel header, e.g. a page-level save button. */
  headerAction?: ReactNode;
}) {
  return (
    <Paper variant="outlined" component="section" sx={{ p: 3 }}>
      <Stack
        direction="row"
        justifyContent="space-between"
        alignItems="flex-start"
        spacing={2}
      >
        <Typography variant="h2" component="h2">
          {title}
        </Typography>
        {headerAction}
      </Stack>
      {description && (
        <Typography variant="body2" color="text.secondary" sx={{ mt: 1, maxWidth: "80ch" }}>
          {description}
        </Typography>
      )}
      <Divider sx={{ my: 2.5 }} />
      {children}
      {actions && <Box sx={{ mt: 2.5 }}>{actions}</Box>}
    </Paper>
  );
}

/** Per-panel save button plus the inline result of that panel's last save. */
export function SaveRow({
  mutation,
  successMessage,
  disabled,
  extra,
}: {
  mutation: UseMutationResult<unknown, unknown, void, unknown>;
  successMessage: string;
  disabled?: boolean;
  extra?: ReactNode;
}) {
  return (
    <Stack spacing={2}>
      <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
        <Button
          variant="contained"
          disabled={mutation.isPending || disabled}
          onClick={() => mutation.mutate()}
        >
          {mutation.isPending ? "Saving…" : "Save"}
        </Button>
        {extra}
      </Stack>
      {mutation.isSuccess && <Alert severity="success">{successMessage}</Alert>}
      {mutation.isError && (
        <Alert severity="error">{(mutation.error as Error).message}</Alert>
      )}
    </Stack>
  );
}
