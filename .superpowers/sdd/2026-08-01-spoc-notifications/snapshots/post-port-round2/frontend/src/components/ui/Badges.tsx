import { Box, IconButton, Stack, Tooltip, Typography } from "@mui/material";
import CloseIcon from "@mui/icons-material/Close";
import { COLOR, RADIUS, SEVERITY_BADGE } from "../../theme/stitch";
import { PRIORITY_BUCKET_COLOR, SOLUTION_STATUS_COLOR } from "../../theme/chartPalette";

/**
 * The 11px uppercase status badge from the Vulnerabilities screen: solid fill, white text,
 * 2px radius so it never reads as a button.
 */
export function StatusBadge({
  label,
  color,
  title,
}: {
  label: string;
  color: string;
  title?: string;
}) {
  const badge = (
    <Box
      component="span"
      sx={{
        display: "inline-block",
        typography: "overline",
        bgcolor: color,
        color: COLOR.onPrimary,
        px: 0.75,
        py: "1px",
        borderRadius: `${RADIUS.sm}px`,
        whiteSpace: "nowrap",
      }}
    >
      {label}
    </Box>
  );
  return title ? <Tooltip title={title}>{badge}</Tooltip> : badge;
}

export function SeverityBadge({ value }: { value?: string | null }) {
  if (!value) return <Muted />;
  return <StatusBadge label={value} color={SEVERITY_BADGE[value] ?? COLOR.outline} />;
}

export function PriorityBadge({ value }: { value?: string | null }) {
  if (!value) return <Muted label="unscored" />;
  return <StatusBadge label={value} color={PRIORITY_BUCKET_COLOR[value] ?? COLOR.outline} />;
}

export function SolutionStatusBadge({ value }: { value?: string | null }) {
  if (!value) return <Muted />;
  return (
    <StatusBadge
      label={value.replace(/_/g, " ")}
      color={SOLUTION_STATUS_COLOR[value] ?? COLOR.outline}
    />
  );
}

/**
 * A secondary marker that qualifies the row it sits on (KEV, EXPLOIT, a tag). Smaller and
 * outlined rather than filled, so it never competes with the severity badge beside it.
 */
export function MetaTag({
  label,
  tone = "neutral",
  title,
}: {
  label: string;
  tone?: "neutral" | "alarm";
  title?: string;
}) {
  const alarm = tone === "alarm";
  const tag = (
    <Box
      component="span"
      sx={{
        display: "inline-block",
        fontSize: 9,
        lineHeight: "14px",
        fontWeight: 600,
        letterSpacing: "0.05em",
        textTransform: "uppercase",
        px: 0.5,
        borderRadius: `${RADIUS.sm}px`,
        border: "1px solid",
        borderColor: alarm ? COLOR.errorContainer : COLOR.outlineVariant,
        bgcolor: alarm ? COLOR.errorContainer : COLOR.surfaceContainerHigh,
        color: alarm ? COLOR.onErrorContainer : COLOR.onSurfaceVariant,
        whiteSpace: "nowrap",
      }}
    >
      {label}
    </Box>
  );
  return title ? <Tooltip title={title}>{tag}</Tooltip> : tag;
}

/**
 * The 0-100 weighted score as a mono figure over a short proportional track. 68 vs 74 is a
 * hard read as digits alone and obvious as two bar lengths; the colour tracks the bucket
 * the score produced, so bar and pill on the same row never disagree.
 */
export function RiskScore({ value, bucket }: { value?: number | null; bucket?: string | null }) {
  if (value == null) {
    return (
      <Tooltip title="Not scored by the weighted scorer">
        <Typography variant="body2" color="text.disabled">
          —
        </Typography>
      </Tooltip>
    );
  }
  const score = Math.max(0, Math.min(100, Number(value)));
  const color = PRIORITY_BUCKET_COLOR[bucket ?? ""] ?? COLOR.onSurfaceVariant;
  return (
    <Stack direction="row" alignItems="center" spacing={1}>
      <Typography className="mono-bold" sx={{ color, minWidth: 20, textAlign: "right" }}>
        {score.toFixed(0)}
      </Typography>
      <Box
        aria-hidden
        sx={{
          width: 48,
          height: 6,
          bgcolor: COLOR.surfaceContainerHighest,
          borderRadius: `${RADIUS.pill}px`,
          overflow: "hidden",
        }}
      >
        <Box sx={{ width: `${score}%`, height: "100%", bgcolor: color }} />
      </Box>
    </Stack>
  );
}

/**
 * An applied filter, shown as a removable chip: field name in caps, value in ink, a close
 * affordance. Filters that are on but invisible are the fastest way to make a data table
 * lie, so every active one gets a chip.
 */
export function FilterChip({
  field,
  value,
  onClear,
}: {
  field: string;
  value: string;
  onClear: () => void;
}) {
  return (
    <Stack
      direction="row"
      alignItems="center"
      spacing={0.5}
      sx={{
        bgcolor: COLOR.surfaceContainerLow,
        border: `1px solid ${COLOR.outlineVariant}`,
        borderRadius: `${RADIUS.sm}px`,
        pl: 0.75,
        pr: 0.25,
        height: 24,
      }}
    >
      <Typography variant="overline" color="text.secondary">
        {field}:
      </Typography>
      <Typography variant="body2" sx={{ fontWeight: 500 }}>
        {value}
      </Typography>
      <IconButton
        size="small"
        aria-label={`Clear ${field} filter`}
        onClick={onClear}
        sx={{ p: 0.25, "&:hover": { color: COLOR.error, backgroundColor: "transparent" } }}
      >
        <CloseIcon sx={{ fontSize: 14 }} />
      </IconButton>
    </Stack>
  );
}

function Muted({ label = "—" }: { label?: string }) {
  return (
    <Typography variant="body2" color="text.disabled">
      {label}
    </Typography>
  );
}
