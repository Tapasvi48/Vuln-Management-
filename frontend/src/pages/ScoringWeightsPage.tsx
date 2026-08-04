import { useEffect, useMemo, useState } from "react";
import { Link as RouterLink } from "react-router-dom";
import {
  Alert,
  Box,
  Button,
  Chip,
  Divider,
  FormControlLabel,
  LinearProgress,
  MenuItem,
  Select,
  Slider,
  Stack,
  Switch,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import { SaveRow, SettingsPanel } from "../components/settings/SettingsPanel";
import { badgeInk } from "../theme/stitch";
import {
  PrioritizationTiers,
  ScoringConfig,
  ScoringConfigUpdate,
  ScoringOptions,
  getPrioritizationTiers,
  getScoringConfig,
  previewScore,
  updatePrioritizationTiers,
  updateScoringConfig,
} from "../api/client";

const PAGE_DESCRIPTION =
  "Which prioritization tiers run, and how the signals they produce are weighted. Every " +
  "vulnerability gets a deterministic 0-100 score built from these weighted signals, and " +
  "the score decides its bucket. The weighted score runs with no AI call, so it covers the " +
  "whole estate; the model contributes one weighted signal rather than deciding the outcome. " +
  "Changes apply on the next prioritization run.";

const BUCKET_COLOR: Record<string, string> = {
  critical: "#b3261e",
  high: "#e46962",
  medium: "#f2b8b5",
  low: "#8e918f",
};

// Distinct hue per signal so the weight bar, the preview breakdown and the table all read as
// the same object. Deliberately not the severity palette - these are signals, not severities.
const SIGNAL_COLOR: Record<string, string> = {
  exploit_evidence: "#8c1d18",
  node_criticality: "#1f5f8b",
  epss: "#2e7d5b",
  cvss: "#7a5c26",
  ai_judgment: "#5b4a8a",
  host_count: "#4a5b6b",
};

// ---------------------------------------------------------------------------
// Prioritization tiers - moved here from AI Settings. Which tiers are allowed to run is a
// scoring decision, not a model-provider one, and it belongs beside the weights that decide
// what those tiers are worth. It keeps its own endpoint and its own save button.
// ---------------------------------------------------------------------------

const TIER_LABELS: { key: keyof PrioritizationTiers; label: string; help: string }[] = [
  { key: "sop", label: "SOP rules", help: "Admin-defined rules win outright when they match." },
  {
    key: "public_exploit",
    label: "Public exploit feeds",
    help: "CISA KEV, VulnCheck KEV, ExploitDB/Metasploit, GreyNoise active exploitation.",
  },
  {
    key: "ai_reasoning",
    label: "AI reasoning",
    help: "Ollama's own judgment when no SOP rule or exploit feed applies.",
  },
];

function PrioritizationTiersPanel() {
  const queryClient = useQueryClient();
  const [tiers, setTiers] = useState<PrioritizationTiers>({
    sop: true,
    public_exploit: true,
    ai_reasoning: true,
  });

  const tiersQuery = useQuery({
    queryKey: ["prioritization-tiers"],
    queryFn: getPrioritizationTiers,
  });

  useEffect(() => {
    if (tiersQuery.data) setTiers(tiersQuery.data);
  }, [tiersQuery.data]);

  const saveMutation = useMutation({
    mutationFn: async () => {
      await updatePrioritizationTiers(tiers);
    },
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["prioritization-tiers"] }),
  });

  const allOff = !tiers.sop && !tiers.public_exploit && !tiers.ai_reasoning;

  return (
    <SettingsPanel
      title="Prioritization tiers"
      description="Turn a tier off to skip it entirely - scoring falls through to the next enabled tier (SOP → public exploit feeds → AI reasoning → deterministic fallback). Saves on its own, separately from the weights below."
      actions={<SaveRow mutation={saveMutation} successMessage="Tiers saved." />}
    >
      <Stack spacing={1}>
        {TIER_LABELS.map((t) => (
          <FormControlLabel
            key={t.key}
            control={
              <Switch
                checked={tiers[t.key]}
                onChange={(e) => setTiers((prev) => ({ ...prev, [t.key]: e.target.checked }))}
                inputProps={{ "aria-label": t.label }}
              />
            }
            label={
              <Box>
                <Typography variant="body2">{t.label}</Typography>
                <Typography variant="caption" color="text.secondary">
                  {t.help}
                </Typography>
              </Box>
            }
          />
        ))}
        {allOff && (
          <Alert severity="warning">
            Every tier is off — scoring will use only the deterministic fallback.
          </Alert>
        )}
      </Stack>
    </SettingsPanel>
  );
}

/** Horizontal proportion bar - shows at a glance how the 100 points are split. Signals that
 *  are switched off contribute 0, so they render as no segment even though their weight is
 *  still stored for the day the switch goes back on. */
function WeightBar({
  weights,
  order,
  enabled,
}: {
  weights: Record<string, number>;
  order: string[];
  enabled?: Set<string>;
}) {
  const total = order.reduce(
    (sum, key) => sum + (enabled && !enabled.has(key) ? 0 : (weights[key] ?? 0)),
    0
  );
  if (total <= 0) return null;
  return (
    <Box
      sx={{
        display: "flex",
        height: 14,
        borderRadius: 1,
        overflow: "hidden",
        border: "1px solid",
        borderColor: "divider",
      }}
    >
      {order.map((key) => {
        if (enabled && !enabled.has(key)) return null;
        const value = weights[key] ?? 0;
        if (value <= 0) return null;
        return (
          <Tooltip key={key} title={`${key}: ${value} pts`}>
            <Box
              sx={{
                width: `${(value / total) * 100}%`,
                bgcolor: SIGNAL_COLOR[key] ?? "grey.500",
              }}
            />
          </Tooltip>
        );
      })}
    </Box>
  );
}

// Quick-set presets for the weight editors. "Balanced" is the shipped default; the rest are
// deliberate trade-offs an analyst can try without typing out six numbers.
const WEIGHT_PRESETS: { name: string; help: string; weights: Record<string, number> }[] = [
  {
    name: "Balanced",
    help: "the shipped default - every signal carries its intended share.",
    weights: { exploit_evidence: 30, node_criticality: 20, epss: 15, cvss: 15, ai_judgment: 10, host_count: 10 },
  },
  {
    name: "Exploit-first",
    help: "double down on confirmed exploitation and KEV; CVSS barely matters.",
    weights: { exploit_evidence: 40, node_criticality: 15, epss: 20, cvss: 5, ai_judgment: 10, host_count: 10 },
  },
  {
    name: "Environment-first",
    help: "criticality and blast radius dominate - what is on the box and how many boxes.",
    weights: { exploit_evidence: 20, node_criticality: 30, epss: 10, cvss: 10, ai_judgment: 5, host_count: 25 },
  },
  {
    name: "Patch-by-severity",
    help: "classic CVSS-driven triage; the least predictive of real-world attack.",
    weights: { exploit_evidence: 15, node_criticality: 15, epss: 10, cvss: 40, ai_judgment: 5, host_count: 15 },
  },
];

function WeightEditor({
  config,
  weights,
  enabled,
  onToggle,
  onChange,
  onReset,
}: {
  config: ScoringConfig;
  weights: Record<string, number>;
  enabled: Set<string>;
  onToggle: (key: string, on: boolean) => void;
  onChange: (key: string, value: number) => void;
  onReset: () => void;
}) {
  const order = config.signals.map((s) => s.key);
  const total = order.reduce(
    (sum, key) => sum + (enabled.has(key) ? (weights[key] ?? 0) : 0),
    0
  );

  return (
    <Stack spacing={2}>
      <WeightBar weights={weights} order={order} enabled={enabled} />
      <Stack direction="row" alignItems="center" spacing={1} flexWrap="wrap" useFlexGap>
        <Typography variant="body2" color="text.secondary">
          Total (enabled):
        </Typography>
        <Chip
          size="small"
          label={`${total.toFixed(0)} pts`}
          color={Math.abs(total - 100) < 0.01 ? "default" : "warning"}
        />
        <Box sx={{ flexGrow: 1 }} />
        <Button size="small" onClick={onReset}>
          Reset to recommended
        </Button>
      </Stack>
      <Stack direction="row" alignItems="center" spacing={1} flexWrap="wrap" useFlexGap>
        <Typography variant="body2" color="text.secondary">
          Presets:
        </Typography>
        {WEIGHT_PRESETS.map((preset) => (
          <Tooltip key={preset.name} title={preset.help}>
            <Chip
              size="small"
              variant="outlined"
              label={preset.name}
              onClick={() => {
                Object.entries(preset.weights).forEach(([key, value]) => onChange(key, value));
              }}
            />
          </Tooltip>
        ))}
      </Stack>
      <Divider />
      {config.signals.map((signal) => {
        const isOn = enabled.has(signal.key);
        return (
          <Box key={signal.key}>
            <Stack direction="row" alignItems="center" spacing={2}>
              <Switch
                size="small"
                checked={isOn}
                onChange={(e) => onToggle(signal.key, e.target.checked)}
                inputProps={{ "aria-label": `Toggle ${signal.label}` }}
              />
              <Box
                sx={{
                  width: 10,
                  height: 10,
                  borderRadius: "50%",
                  bgcolor: isOn ? (SIGNAL_COLOR[signal.key] ?? "grey.500") : "action.disabled",
                  flexShrink: 0,
                }}
              />
              <Typography sx={{ minWidth: 210, color: isOn ? undefined : "text.disabled" }}>
                {signal.label}
              </Typography>
              <Slider
                size="small"
                value={isOn ? (weights[signal.key] ?? 0) : 0}
                min={0}
                max={60}
                step={1}
                disabled={!isOn}
                onChange={(_, value) => onChange(signal.key, value as number)}
                sx={{ flexGrow: 1, maxWidth: 320 }}
              />
              <TextField
                size="small"
                type="number"
                value={isOn ? (weights[signal.key] ?? 0) : 0}
                disabled={!isOn}
                onChange={(e) => onChange(signal.key, Number(e.target.value))}
                inputProps={{ min: 0, max: 100, step: 1 }}
                sx={{ width: 90 }}
              />
            </Stack>
            <Typography
              variant="caption"
              color={isOn ? "text.secondary" : "text.disabled"}
              sx={{ pl: 6, display: "block" }}
            >
              {isOn ? signal.help : "Switched off - this signal contributes 0 to the score."}
            </Typography>
          </Box>
        );
      })}
    </Stack>
  );
}

/** "Try it" panel - scores a hypothetical finding through the real backend scorer. */
function PreviewPanel({
  config,
  weights,
  noEvidenceWeights,
  enabledSignals,
}: {
  config: ScoringConfig;
  weights: Record<string, number>;
  noEvidenceWeights: Record<string, number>;
  enabledSignals: string[];
}) {
  const [cvss, setCvss] = useState(7.5);
  const [epssPercentile, setEpssPercentile] = useState(0.8);
  const [criticality, setCriticality] = useState(5);
  const [hostCount, setHostCount] = useState(25);
  const [aiScore, setAiScore] = useState(60);
  const [evidence, setEvidence] = useState<string[]>(["cisa_kev"]);

  const preview = useQuery({
    // Weights are in the key so the preview re-runs the moment a slider moves - the point of
    // the panel is seeing the effect of an unsaved edit.
    queryKey: [
      "score-preview",
      cvss,
      epssPercentile,
      criticality,
      hostCount,
      aiScore,
      evidence.join(","),
      JSON.stringify(weights),
      JSON.stringify(noEvidenceWeights),
      JSON.stringify(enabledSignals),
    ],
    queryFn: () =>
      previewScore({
        cvss_v3: cvss,
        epss_percentile: epssPercentile,
        node_criticality: criticality,
        host_count: hostCount,
        ai_risk_score: aiScore,
        evidence,
        weights,
        no_evidence_weights: noEvidenceWeights,
        enabled_signals: enabledSignals,
      }),
  });

  const toggleEvidence = (key: string) =>
    setEvidence((prev) =>
      prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]
    );

  const result = preview.data;

  return (
    <Stack spacing={2}>
      <Stack direction={{ xs: "column", md: "row" }} spacing={3}>
        <Stack spacing={2} sx={{ flex: 1, minWidth: 280 }}>
          <Box>
            <Typography variant="body2">CVSS v3: {cvss.toFixed(1)}</Typography>
            <Slider
              size="small"
              value={cvss}
              min={0}
              max={10}
              step={0.1}
              onChange={(_, v) => setCvss(v as number)}
            />
          </Box>
          <Box>
            <Typography variant="body2">
              EPSS percentile: {epssPercentile.toFixed(2)}
            </Typography>
            <Slider
              size="small"
              value={epssPercentile}
              min={0}
              max={1}
              step={0.01}
              onChange={(_, v) => setEpssPercentile(v as number)}
            />
          </Box>
          <Box>
            <Typography variant="body2">Node criticality: {criticality}/10</Typography>
            <Slider
              size="small"
              value={criticality}
              min={1}
              max={10}
              step={1}
              marks
              onChange={(_, v) => setCriticality(v as number)}
            />
          </Box>
          <Box>
            <Typography variant="body2">Hosts affected: {hostCount}</Typography>
            <Slider
              size="small"
              value={hostCount}
              min={0}
              max={1000}
              step={1}
              onChange={(_, v) => setHostCount(v as number)}
            />
          </Box>
          <Box>
            <Typography variant="body2">AI risk score: {aiScore}/100</Typography>
            <Slider
              size="small"
              value={aiScore}
              min={0}
              max={100}
              step={1}
              onChange={(_, v) => setAiScore(v as number)}
            />
          </Box>
          <Box>
            <Typography variant="body2" sx={{ mb: 1 }}>
              Exploit evidence
            </Typography>
            <Stack direction="row" flexWrap="wrap" gap={1}>
              {config.evidence_tier_meta.map((tier) => (
                <Chip
                  key={tier.key}
                  label={tier.label}
                  size="small"
                  variant={evidence.includes(tier.key) ? "filled" : "outlined"}
                  color={evidence.includes(tier.key) ? "primary" : "default"}
                  onClick={() => toggleEvidence(tier.key)}
                />
              ))}
            </Stack>
          </Box>
        </Stack>

        <Box sx={{ flex: 1, minWidth: 300 }}>
          {result && (
            <Stack spacing={2}>
              <Stack direction="row" alignItems="baseline" spacing={2}>
                <Typography variant="h3">{result.score.toFixed(0)}</Typography>
                <Typography variant="body2" color="text.secondary">
                  / 100
                </Typography>
                <Chip
                  label={result.bucket}
                  sx={{
                    bgcolor: BUCKET_COLOR[result.bucket],
                    color: badgeInk(BUCKET_COLOR[result.bucket]),
                    fontWeight: 600,
                    textTransform: "uppercase",
                  }}
                />
              </Stack>
              {result.evidence_tier === null && (
                <Alert severity="info" sx={{ py: 0 }}>
                  No exploit evidence - the redistributed weight set is in use.
                </Alert>
              )}
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell>Signal</TableCell>
                    <TableCell>Value</TableCell>
                    <TableCell align="right">Weight</TableCell>
                    <TableCell align="right">Points</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {result.contributions.map((c) => (
                    <TableRow key={c.key}>
                      <TableCell>
                        <Stack direction="row" alignItems="center" spacing={1}>
                          <Box
                            sx={{
                              width: 8,
                              height: 8,
                              borderRadius: "50%",
                              bgcolor: SIGNAL_COLOR[c.key] ?? "grey.500",
                            }}
                          />
                          <span>{c.label}</span>
                        </Stack>
                      </TableCell>
                      <TableCell>
                        <Typography variant="caption" color="text.secondary">
                          {c.detail}
                        </Typography>
                      </TableCell>
                      <TableCell align="right">{c.weight.toFixed(0)}</TableCell>
                      <TableCell align="right">
                        <strong>{c.points.toFixed(1)}</strong>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </Stack>
          )}
          {preview.isError && (
            <Alert severity="error">Could not compute preview.</Alert>
          )}
        </Box>
      </Stack>
    </Stack>
  );
}

export function ScoringWeightsPage() {
  const queryClient = useQueryClient();
  const { data: config, isLoading, isError } = useQuery({
    queryKey: ["scoring-config"],
    queryFn: getScoringConfig,
  });

  const [weights, setWeights] = useState<Record<string, number>>({});
  const [noEvidenceWeights, setNoEvidenceWeights] = useState<Record<string, number>>({});
  const [thresholds, setThresholds] = useState<Record<string, number>>({});
  const [options, setOptions] = useState<ScoringOptions | null>(null);

  // Seed local edit state once the server config arrives, and re-seed whenever it changes
  // (e.g. after a save returns the normalized values the backend actually stored).
  useEffect(() => {
    if (!config) return;
    setWeights(config.weights);
    setNoEvidenceWeights(config.no_evidence_weights);
    setThresholds(config.thresholds);
    setOptions(config.options);
  }, [config]);

  const saveMutation = useMutation({
    mutationFn: (patch: ScoringConfigUpdate) => updateScoringConfig(patch),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["scoring-config"] }),
  });

  const dirty = useMemo(() => {
    if (!config || !options) return false;
    return (
      JSON.stringify(weights) !== JSON.stringify(config.weights) ||
      JSON.stringify(noEvidenceWeights) !== JSON.stringify(config.no_evidence_weights) ||
      JSON.stringify(thresholds) !== JSON.stringify(config.thresholds) ||
      JSON.stringify(options) !== JSON.stringify(config.options)
    );
  }, [config, weights, noEvidenceWeights, thresholds, options]);

  // Signals currently switched on, as a stable sorted array (toggle handler and preview key on
  // it, and the save button persists it inside options.enabled_signals).
  const enabledSignals = useMemo(() => {
    if (!config || !options) return [];
    return config.signals.map((s: { key: string }) => s.key).filter((key: string) => options.enabled_signals.includes(key));
  }, [config, options]);

  // WeightEditor/WeightBar do membership tests per signal, so they take a Set. Derived here
  // rather than at the call sites so both editors share one instance per render.
  const enabledSet = useMemo(() => new Set(enabledSignals), [enabledSignals]);

  if (isLoading) {
    return (
      <Stack spacing={3}>
        <PageHeader title="Scoring" description={PAGE_DESCRIPTION} />
        <LinearProgress aria-label="Loading scoring configuration" />
      </Stack>
    );
  }
  if (isError || !config || !options) {
    return (
      <Stack spacing={3}>
        <PageHeader title="Scoring" description={PAGE_DESCRIPTION} />
        <Alert severity="error">Could not load the scoring configuration.</Alert>
      </Stack>
    );
  }

  const saveAll = () =>
    saveMutation.mutate({
      weights,
      no_evidence_weights: noEvidenceWeights,
      thresholds,
      options,
    });

  return (
    <Stack spacing={3}>
      <PageHeader title="Scoring" description={PAGE_DESCRIPTION} />

      <PrioritizationTiersPanel />

      {saveMutation.isError && (
        <Alert severity="error">Could not save - the configuration is unchanged.</Alert>
      )}
      {saveMutation.isSuccess && !dirty && (
        <Alert severity="success">Saved. Re-run prioritization to apply it.</Alert>
      )}

      <SettingsPanel
        title="Signal weights"
        description="Points each signal contributes to the 0-100 score when exploit evidence exists."
        headerAction={
          <Button
            variant="contained"
            onClick={saveAll}
            disabled={!dirty || saveMutation.isPending}
          >
            {saveMutation.isPending ? "Saving..." : "Save all changes"}
          </Button>
        }
      >
        <WeightEditor
          config={config}
          weights={weights}
          enabled={enabledSet}
          onToggle={(key, on) =>
            setOptions((prev) => {
              if (!prev) return prev;
              const next = new Set(prev.enabled_signals);
              if (on) next.add(key);
              else next.delete(key);
              return { ...prev, enabled_signals: config.signals.map((s: { key: string }) => s.key).filter((k: string) => next.has(k)) };
            })
          }
          onChange={(key, value) => setWeights((prev) => ({ ...prev, [key]: value }))}
          onReset={() => setWeights(config.default_weights)}
        />
      </SettingsPanel>

      <SettingsPanel
        title="Weights when no exploit evidence exists"
        description={
          "When no feed and no model opinion evidences exploitation, the exploit term measures " +
          "nothing. Rather than compressing every unproven finding into one narrow band, its " +
          "share is redistributed onto the environment signals - blast radius and node " +
          "criticality become the best available proxy."
        }
      >
        <Stack spacing={2}>
          <FormControlLabel
            control={
              <Switch
                checked={options.redistribute_when_no_evidence}
                onChange={(e) =>
                  setOptions({ ...options, redistribute_when_no_evidence: e.target.checked })
                }
              />
            }
            label="Redistribute weights when there is no exploit evidence"
          />
          {options.redistribute_when_no_evidence && (
            <WeightEditor
              config={config}
              weights={noEvidenceWeights}
              enabled={enabledSet}
              onToggle={(key, on) =>
                setOptions((prev) => {
                  if (!prev) return prev;
                  const next = new Set(prev.enabled_signals);
                  if (on) next.add(key);
                  else next.delete(key);
                  return { ...prev, enabled_signals: config.signals.map((s: { key: string }) => s.key).filter((k: string) => next.has(k)) };
                })
              }
              onChange={(key, value) =>
                setNoEvidenceWeights((prev) => ({ ...prev, [key]: value }))
              }
              onReset={() => setNoEvidenceWeights(config.default_no_evidence_weights)}
            />
          )}
        </Stack>
      </SettingsPanel>

      <SettingsPanel
        title="Bucket thresholds"
        description="Score at or above which a finding lands in each bucket. Anything below the medium threshold is low."
      >
        <Stack direction="row" spacing={3} flexWrap="wrap" useFlexGap>
          {["critical", "high", "medium"].map((bucket) => (
            <TextField
              key={bucket}
              label={bucket}
              type="number"
              size="small"
              value={thresholds[bucket] ?? 0}
              onChange={(e) =>
                setThresholds((prev) => ({ ...prev, [bucket]: Number(e.target.value) }))
              }
              inputProps={{ min: 0, max: 100, step: 1 }}
              sx={{ width: 140 }}
            />
          ))}
          <Box>
            <TextField
              label="Prioritize at or above"
              type="number"
              size="small"
              value={options.prioritize_threshold}
              onChange={(e) =>
                setOptions({ ...options, prioritize_threshold: Number(e.target.value) })
              }
              inputProps={{ min: 0, max: 100, step: 1 }}
              sx={{ width: 160 }}
            />
            <Typography variant="caption" color="text.secondary" sx={{ display: "block", mt: 0.5 }}>
              What the Prioritized tab on each LOB counts as worth acting on - separate from the
              bucket boundaries above.
            </Typography>
          </Box>
        </Stack>
      </SettingsPanel>

      <SettingsPanel
        title="Node criticality"
        description="What any inventory value is worth as input to the node criticality signal - by node type, OEM, or any other mapped inventory field. Anything you don't set scores 5 (average)."
        headerAction={
          <Button variant="outlined" component={RouterLink} to="/settings/legacy/scoring/node-criticality">
            Edit weights
          </Button>
        }
      >
        <Typography variant="body2" color="text.secondary">
          Weighting moved to its own page so it can match on any inventory field, not just the
          node type. Per-asset criticality labels on the inventory table still override a
          weight when present.
        </Typography>
      </SettingsPanel>

      <SettingsPanel
        title="SOP rule behaviour"
        description={
          "In adjust mode an SOP rule shifts the computed bucket and tags the finding, then " +
          "normal ranking continues on exploitability, EPSS, CVSS and criticality. In override " +
          "mode a rule sets the bucket outright and no other signal is consulted."
        }
      >
        <Stack spacing={2}>
          <Stack direction="row" spacing={2} alignItems="center" flexWrap="wrap" useFlexGap>
            <Select
              size="small"
              value={options.sop_mode}
              onChange={(e) =>
                setOptions({ ...options, sop_mode: e.target.value as ScoringOptions["sop_mode"] })
              }
              sx={{ minWidth: 220 }}
            >
              <MenuItem value="adjust">Adjust severity, keep ranking</MenuItem>
              <MenuItem value="override">Override bucket entirely (legacy)</MenuItem>
            </Select>
            <TextField
              label="Max bucket shift"
              type="number"
              size="small"
              value={options.sop_max_bucket_shift}
              disabled={options.sop_mode !== "adjust"}
              onChange={(e) =>
                setOptions({ ...options, sop_max_bucket_shift: Number(e.target.value) })
              }
              inputProps={{ min: 0, max: 3, step: 1 }}
              sx={{ width: 160 }}
            />
          </Stack>
          <Alert severity="info" sx={{ py: 0 }}>
            Confirmed exploit evidence is applied after the SOP shift, so no rule can push an
            actively-exploited vulnerability below critical, or a KEV-confirmed one below high.
          </Alert>
        </Stack>
      </SettingsPanel>

      <SettingsPanel
        title="Normalization options"
        description="How raw signal values are mapped onto the 0-1 range before weighting."
      >
        <Stack spacing={2}>
          <FormControlLabel
            control={
              <Switch
                checked={options.use_epss_percentile}
                onChange={(e) =>
                  setOptions({ ...options, use_epss_percentile: e.target.checked })
                }
              />
            }
            label="Rank on EPSS percentile rather than the raw probability (recommended)"
          />
          <Stack direction="row" spacing={2} alignItems="center">
            <TextField
              label="Host count cap"
              type="number"
              size="small"
              value={options.host_count_cap}
              onChange={(e) =>
                setOptions({ ...options, host_count_cap: Number(e.target.value) })
              }
              inputProps={{ min: 2, step: 1 }}
              sx={{ width: 160 }}
            />
            <Typography variant="caption" color="text.secondary">
              Blast radius is log-scaled and saturates here. Keep this term's weight low:
              weighting host count heavily floats ubiquitous low-severity findings to the top.
            </Typography>
          </Stack>
        </Stack>
      </SettingsPanel>

      <SettingsPanel
        title="Try it"
        description="Scores a hypothetical finding through the real scorer, using the weights currently on this page - including unsaved edits."
      >
        <PreviewPanel
          config={config}
          weights={weights}
          noEvidenceWeights={noEvidenceWeights}
          enabledSignals={enabledSignals}
        />
      </SettingsPanel>
    </Stack>
  );
}
