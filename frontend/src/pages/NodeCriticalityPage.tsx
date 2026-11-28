import { useEffect, useMemo, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  Divider,
  IconButton,
  InputAdornment,
  List,
  ListItemButton,
  Paper,
  Slider,
  Stack,
  Switch,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import AddIcon from "@mui/icons-material/Add";
import RemoveIcon from "@mui/icons-material/Remove";
import SearchIcon from "@mui/icons-material/Search";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import { SaveRow, SettingsPanel } from "../components/settings/SettingsPanel";
import { ACCENT, COLOR, TYPE } from "../theme/stitch";
import {
  type CriticalityField,
  type CriticalityRules,
  type CriticalityValue,
  getNodeCriticality,
  getNodeCriticalityValues,
  updateNodeCriticality,
} from "../api/client";

/**
 * Node criticality — how much each inventory value raises or lowers an asset's importance.
 *
 * Three panels, in the order the job is actually done:
 *   1. pick the FIELD you are weighting (node type, OEM, MSP, any mapped inventory field);
 *   2. weight its values right there in the list — every row carries its own −/+ control, so
 *      going through thirty node types is thirty clicks, not thirty select-then-drag trips;
 *   3. the detail pane is for the one value you want to think about, with the slider, the
 *      reset, and the explanation of what the number does.
 *
 * The field panel exists because the value list is field-scoped in the data model
 * ({field_key: {value: weight}}) but used to be presented as one flat scroll of every field
 * at once — which is unreadable the moment an inventory maps more than two or three columns.
 */

const PAGE_DESCRIPTION =
  "Weight (1-10, higher = more critical) any inventory field value - node type, OEM, MSP, or " +
  "any other mapped inventory field. This is the raw input to the node criticality signal on " +
  "the Scoring page. A node type you don't set here takes its rating from the telecom catalog " +
  "(Settings > Node criticality); anything else you don't set scores 5. A per-asset criticality label " +
  "on the inventory table overrides these weights when present. Apply saved weights with a " +
  "prioritization run.";

const MIN_WEIGHT = 1;
const MAX_WEIGHT = 10;

/** 1-10 -> the word an analyst would use for it. The number alone doesn't say which end
 *  is "more critical", and the page is read by people who did not write it. */
function weightLabel(weight: number): string {
  if (weight >= 9) return "Highest";
  if (weight >= 7) return "Elevated";
  if (weight >= 4) return "Average";
  if (weight >= 2) return "Low";
  return "Lowest";
}

function weightColor(weight: number, isSet: boolean): string {
  if (!isSet) return COLOR.onSurfaceVariant;
  if (weight >= 8) return ACCENT.blue;
  return COLOR.onSurfaceVariant;
}

/**
 * The inline weight control on a value row: −, the number, +.
 *
 * A slider per row would be unusable at list density and a bare number input needs a
 * keyboard trip per value; a stepper is one click per step and stays legible at 28px tall.
 * Clicks are stopped from bubbling so nudging a weight does not also re-select the row.
 */
function WeightStepper({
  value,
  isSet,
  onChange,
  label,
}: {
  value: number;
  isSet: boolean;
  onChange: (weight: number) => void;
  label: string;
}) {
  const nudge = (delta: number) => (e: React.MouseEvent) => {
    e.stopPropagation();
    onChange(Math.min(MAX_WEIGHT, Math.max(MIN_WEIGHT, value + delta)));
  };

  return (
    <Stack
      direction="row"
      alignItems="center"
      spacing={0.25}
      sx={{
        flexShrink: 0,
        border: `1px solid ${isSet ? ACCENT.blue : COLOR.outline}`,
        borderRadius: "999px",
        px: 0.25,
        bgcolor: isSet ? `${ACCENT.blue}1f` : "transparent",
      }}
      onClick={(e) => e.stopPropagation()}
    >
      <IconButton
        size="small"
        aria-label={`Lower ${label} criticality`}
        disabled={value <= MIN_WEIGHT}
        onClick={nudge(-1)}
        sx={{ p: 0.25 }}
      >
        <RemoveIcon sx={{ fontSize: 15 }} />
      </IconButton>
      <Typography
        sx={{
          minWidth: 26,
          textAlign: "center",
          fontSize: 12.5,
          fontWeight: 600,
          fontVariantNumeric: "tabular-nums",
          color: weightColor(value, isSet),
        }}
      >
        {value}
      </Typography>
      <IconButton
        size="small"
        aria-label={`Raise ${label} criticality`}
        disabled={value >= MAX_WEIGHT}
        onClick={nudge(1)}
        sx={{ p: 0.25 }}
      >
        <AddIcon sx={{ fontSize: 15 }} />
      </IconButton>
    </Stack>
  );
}

export function NodeCriticalityPage() {
  const queryClient = useQueryClient();
  const { data: values } = useQuery({
    queryKey: ["node-criticality-values"],
    queryFn: getNodeCriticalityValues,
  });
  const { data: settings, isLoading } = useQuery({
    queryKey: ["node-criticality"],
    queryFn: getNodeCriticality,
  });

  const [rules, setRules] = useState<CriticalityRules>({});
  const [fieldKey, setFieldKey] = useState<string | null>(null);
  const [selected, setSelected] = useState<{ fieldKey: string; value: string } | null>(null);
  const [search, setSearch] = useState("");
  const [onlyWeighted, setOnlyWeighted] = useState(false);

  // Seed local edit state once the server rules arrive, and re-seed after a save returns the
  // normalized store.
  useEffect(() => {
    if (settings) setRules(settings.rules);
  }, [settings]);

  const fields: CriticalityField[] = values?.fields ?? [];
  // node_type leads the list from the API, so the untouched default lands on the field this
  // page is named after.
  const activeFieldKey = fieldKey ?? fields[0]?.field_key ?? null;
  const activeField = fields.find((f) => f.field_key === activeFieldKey) ?? null;

  const defaultWeight = settings?.default_weight ?? 5;

  const setWeight = (field: string, value: string, weight: number | null) => {
    setRules((prev) => {
      const next = { ...prev };
      const bucket = { ...(next[field] ?? {}) };
      if (weight === null) {
        delete bucket[value];
      } else {
        bucket[value] = weight;
      }
      if (Object.keys(bucket).length === 0) delete next[field];
      else next[field] = bucket;
      return next;
    });
  };

  const saveMutation = useMutation({
    mutationFn: async () => updateNodeCriticality(rules),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["node-criticality"] });
      queryClient.invalidateQueries({ queryKey: ["node-criticality-values"] });
    },
  });

  const dirty = useMemo(
    () => JSON.stringify(rules) !== JSON.stringify(settings?.rules ?? {}),
    [rules, settings]
  );

  const ruleCount = useMemo(
    () => Object.values(rules).reduce((n, field) => n + Object.keys(field).length, 0),
    [rules]
  );

  /** Weighted values per field — the count on each field row, so the picker shows where the
   *  work has already been done without opening every field. */
  const weightedByField = useMemo(() => {
    const out: Record<string, number> = {};
    for (const [key, bucket] of Object.entries(rules)) out[key] = Object.keys(bucket).length;
    return out;
  }, [rules]);

  const visibleValues = useMemo(() => {
    if (!activeField) return [];
    const needle = search.trim().toLowerCase();
    return activeField.values.filter((v: CriticalityValue) => {
      if (needle && !v.value.toLowerCase().includes(needle)) return false;
      if (onlyWeighted && rules[activeField.field_key]?.[v.value] === undefined) return false;
      return true;
    });
  }, [activeField, search, onlyWeighted, rules]);

  const selectedField = fields.find((f) => f.field_key === selected?.fieldKey);
  const selectedValue = selectedField?.values.find(
    (v: CriticalityValue) => v.value === selected?.value
  );
  const selectedFallback = selectedValue?.catalog_weight ?? defaultWeight;
  const selectedWeight = selected
    ? (rules[selected.fieldKey]?.[selected.value] ?? selectedFallback)
    : defaultWeight;
  const selectedIsSet =
    selected !== null && rules[selected.fieldKey]?.[selected.value] !== undefined;

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Node criticality"
        description={PAGE_DESCRIPTION}
        meta={
          <Chip
            size="small"
            label={ruleCount === 0 ? "All values at default" : `${ruleCount} weighted value(s)`}
          />
        }
        actions={
          <SaveRow
            mutation={saveMutation}
            successMessage="Criticality weights saved."
            disabled={!dirty}
          />
        }
      />

      {values && fields.length === 0 && (
        <Alert severity="info">
          No inventory values yet. Upload an inventory and map its fields to hosts before
          weighting them here.
        </Alert>
      )}

      <Stack direction={{ xs: "column", lg: "row" }} spacing={2.5} alignItems="stretch">
        {/* 1 — which field are we weighting? */}
        <Paper
          variant="outlined"
          sx={{ width: { xs: "100%", lg: 236 }, flexShrink: 0, p: 1, alignSelf: "flex-start" }}
        >
          <Typography
            sx={{ ...TYPE.labelCaps, color: COLOR.onSurfaceVariant, px: 1, pt: 1, pb: 1 }}
          >
            Field
          </Typography>
          <List dense disablePadding>
            {fields.map((field) => {
              const weighted = weightedByField[field.field_key] ?? 0;
              return (
                <ListItemButton
                  key={field.field_key}
                  selected={field.field_key === activeFieldKey}
                  onClick={() => {
                    setFieldKey(field.field_key);
                    setSearch("");
                  }}
                  sx={{
                    borderRadius: "6px",
                    gap: 1,
                    "&.Mui-selected, &.Mui-selected:hover": { bgcolor: "action.selected" },
                  }}
                >
                  <Box sx={{ minWidth: 0, flexGrow: 1 }}>
                    <Typography variant="body2" noWrap title={field.label}>
                      {field.label}
                    </Typography>
                    <Typography variant="caption" color="text.secondary">
                      {field.values.length} value{field.values.length === 1 ? "" : "s"}
                      {weighted > 0 ? ` · ${weighted} weighted` : ""}
                    </Typography>
                  </Box>
                  {weighted > 0 && (
                    <Box
                      aria-hidden
                      sx={{
                        width: 6,
                        height: 6,
                        borderRadius: "50%",
                        bgcolor: ACCENT.blue,
                        flexShrink: 0,
                      }}
                    />
                  )}
                </ListItemButton>
              );
            })}
          </List>
        </Paper>

        {/* 2 — the values of that field, each settable in place. */}
        <Paper
          variant="outlined"
          sx={{
            flexGrow: 1,
            minWidth: 0,
            display: "flex",
            flexDirection: "column",
            maxHeight: { lg: "74vh" },
          }}
        >
          <Stack spacing={1.5} sx={{ p: 1.5, pb: 1 }}>
            <Stack direction="row" alignItems="center" spacing={1} flexWrap="wrap" useFlexGap>
              <Typography variant="h3" component="h2" sx={{ flexGrow: 1, minWidth: 0 }}>
                {activeField?.label ?? "Values"}
              </Typography>
              <Tooltip title="Show only the values you have given an explicit weight">
                <Stack direction="row" alignItems="center" spacing={0.5}>
                  <Switch
                    size="small"
                    checked={onlyWeighted}
                    onChange={(e) => setOnlyWeighted(e.target.checked)}
                    inputProps={{ "aria-label": "Show only weighted values" }}
                  />
                  <Typography variant="caption" color="text.secondary">
                    Weighted only
                  </Typography>
                </Stack>
              </Tooltip>
            </Stack>
            <TextField
              size="small"
              placeholder={`Search ${activeField?.label?.toLowerCase() ?? "values"}`}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              inputProps={{ "aria-label": "Search values" }}
              InputProps={{
                startAdornment: (
                  <InputAdornment position="start">
                    <SearchIcon sx={{ fontSize: 18 }} />
                  </InputAdornment>
                ),
              }}
            />
          </Stack>
          <Divider />

          <Box sx={{ overflow: "auto", flexGrow: 1 }}>
            {visibleValues.length === 0 ? (
              <Typography variant="body2" color="text.secondary" sx={{ p: 3 }}>
                {isLoading
                  ? "Loading…"
                  : onlyWeighted
                    ? "No weighted values in this field yet — turn the filter off to weight some."
                    : "No values match that search."}
              </Typography>
            ) : (
              <List dense disablePadding>
                {visibleValues.map((v: CriticalityValue) => {
                  const key = activeField!.field_key;
                  const isSet = rules[key]?.[v.value] !== undefined;
                  // Unset values score what the telecom catalog rates them, when it knows
                  // the node type - show that, not a misleading flat default.
                  const fallback = v.catalog_weight ?? defaultWeight;
                  const weight = rules[key]?.[v.value] ?? fallback;
                  const isSelected =
                    selected?.fieldKey === key && selected?.value === v.value;
                  return (
                    <ListItemButton
                      key={v.value}
                      selected={isSelected}
                      onClick={() => setSelected({ fieldKey: key, value: v.value })}
                      sx={{
                        gap: 1.5,
                        px: 1.5,
                        borderBottom: `1px solid ${COLOR.outlineVariant}`,
                        "&.Mui-selected, &.Mui-selected:hover": { bgcolor: "action.selected" },
                      }}
                    >
                      <Box sx={{ minWidth: 0, flexGrow: 1 }}>
                        <Typography variant="body2" noWrap title={v.value}>
                          {v.value}
                        </Typography>
                        <Typography variant="caption" color="text.secondary">
                          {v.host_count} host{v.host_count === 1 ? "" : "s"} ·{" "}
                          {isSet
                            ? weightLabel(weight)
                            : v.catalog_weight != null
                              ? `catalog ${v.catalog_weight} (${v.catalog_entry})`
                              : `default ${defaultWeight}`}
                        </Typography>
                      </Box>
                      <WeightStepper
                        value={weight}
                        isSet={isSet}
                        label={v.value}
                        onChange={(next) => setWeight(key, v.value, next)}
                      />
                      <Button
                        size="small"
                        disabled={!isSet}
                        onClick={(e) => {
                          e.stopPropagation();
                          setWeight(key, v.value, null);
                        }}
                        sx={{ flexShrink: 0, minWidth: 56 }}
                      >
                        Reset
                      </Button>
                    </ListItemButton>
                  );
                })}
              </List>
            )}
          </Box>

          <Divider />
          <Stack
            direction="row"
            alignItems="center"
            spacing={1}
            sx={{ px: 1.5, py: 1, color: "text.secondary" }}
          >
            <Typography variant="caption">
              {visibleValues.length.toLocaleString()} of{" "}
              {(activeField?.values.length ?? 0).toLocaleString()} shown
            </Typography>
            <Typography variant="caption" sx={{ ml: "auto" }}>
              {dirty ? "Unsaved changes" : "Saved"}
            </Typography>
          </Stack>
        </Paper>

        {/* 3 — the one value you want to think about. */}
        <Box sx={{ width: { xs: "100%", lg: 340 }, flexShrink: 0 }}>
          <SettingsPanel
            title={selected ? selected.value : "No value selected"}
            description={
              selected && selectedField
                ? `${selectedField.label} · ${selectedValue?.host_count ?? 0} host${
                    selectedValue?.host_count === 1 ? "" : "s"
                  }`
                : "Pick a value to fine-tune it. You can also set weights straight from the list without coming here."
            }
          >
            {selected ? (
              <Stack spacing={3}>
                <Stack direction="row" spacing={2} alignItems="center">
                  <Slider
                    value={selectedWeight}
                    min={MIN_WEIGHT}
                    max={MAX_WEIGHT}
                    step={1}
                    marks
                    valueLabelDisplay="auto"
                    onChange={(_, value) =>
                      setWeight(selected.fieldKey, selected.value, value as number)
                    }
                    sx={{ flexGrow: 1 }}
                  />
                  <TextField
                    size="small"
                    type="number"
                    value={selectedWeight}
                    onChange={(e) =>
                      setWeight(selected.fieldKey, selected.value, Number(e.target.value))
                    }
                    inputProps={{ min: MIN_WEIGHT, max: MAX_WEIGHT, step: 1 }}
                    sx={{ width: 72 }}
                  />
                </Stack>
                <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
                  <Chip size="small" label={weightLabel(selectedWeight)} />
                  <Button
                    variant="outlined"
                    size="small"
                    disabled={!selectedIsSet}
                    onClick={() => setWeight(selected.fieldKey, selected.value, null)}
                  >
                    Reset to {selectedValue?.catalog_weight != null ? "catalog" : "default"} (
                    {selectedFallback})
                  </Button>
                </Stack>
                <Typography variant="caption" color="text.secondary">
                  {selectedIsSet
                    ? "This value carries an explicit weight."
                    : selectedValue?.catalog_weight != null
                      ? `No weight set, so it scores ${selectedValue.catalog_weight}/10 from the telecom catalog (${selectedValue.catalog_entry}).`
                      : `Scores the default ${defaultWeight}/10 (average) because no weight is set.`}
                </Typography>
                <Typography variant="caption" color="text.secondary">
                  Highest matching weight wins when a host matches several values. A per-asset
                  criticality label set directly on a host overrides these weights.
                </Typography>
              </Stack>
            ) : (
              <Typography variant="body2" color="text.secondary">
                {isLoading ? "Loading…" : "Select a value to fine-tune it."}
              </Typography>
            )}
          </SettingsPanel>
        </Box>
      </Stack>
    </Stack>
  );
}
