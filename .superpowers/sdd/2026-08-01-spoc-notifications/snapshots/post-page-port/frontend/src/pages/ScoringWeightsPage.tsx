import { useEffect, useMemo, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  Divider,
  FormControlLabel,
  IconButton,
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
import DeleteIcon from "@mui/icons-material/Delete";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import { SaveRow, SettingsPanel } from "../components/settings/SettingsPanel";
import { badgeInk } from "../theme/stitch";
import {
  PrioritizationTiers,
  ScoringConfig,
  ScoringConfigUpdate,
  ScoringOptions,
  getNodeTypeCriticality,
  getPrioritizationTiers,
  getScoringConfig,
  previewScore,
  updateNodeTypeCriticality,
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

// ---------------------------------------------------------------------------
// Node type criticality - moved here from AI Settings. These numbers are the raw input to
// the `node_criticality` signal weighted above, so they belong on the same page.
// ---------------------------------------------------------------------------

function NodeTypeCriticalityPanel() {
  const queryClient = useQueryClient();
  const [weights, setWeights] = useState<Record<string, number>>({});
  const [newNodeType, setNewNodeType] = useState("");
  const [newWeight, setNewWeight] = useState("5");

  const criticalityQuery = useQuery({
    queryKey: ["node-type-criticality"],
    queryFn: getNodeTypeCriticality,
  });

  useEffect(() => {
    if (criticalityQuery.data) setWeights(criticalityQuery.data);
  }, [criticalityQuery.data]);

  const saveMutation = useMutation({
    mutationFn: async () => {
      await updateNodeTypeCriticality(weights);
    },
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["node-type-criticality"] }),
  });

  const parsedWeight = parseInt(newWeight, 10);
  const weightInvalid = Number.isNaN(parsedWeight) || parsedWeight < 1 || parsedWeight > 10;
  const duplicate = Boolean(newNodeType.trim()) && newNodeType.trim() in weights;

  const addRow = () => {
    if (!newNodeType.trim() || weightInvalid) return;
    setWeights((prev) => ({ ...prev, [newNodeType.trim()]: parsedWeight }));
    setNewNodeType("");
    setNewWeight("5");
  };

  return (
    <SettingsPanel
      title="Node type criticality"
      description="Weight (1-10, higher = more critical) per node type. This is the raw value behind the node criticality signal above, and it also breaks ties within the same severity/priority bucket - after blast radius (host count), before the AI's own fine-grained score. Node types with no weight here rank in the middle. Saves on its own."
      actions={<SaveRow mutation={saveMutation} successMessage="Criticality weights saved." />}
    >
      <Stack spacing={2}>
        {Object.keys(weights).length === 0 ? (
          <Typography variant="body2" color="text.secondary">
            No node types weighted yet — everything ranks in the middle.
          </Typography>
        ) : (
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Node type</TableCell>
                <TableCell align="right" sx={{ width: 110 }}>
                  Weight
                </TableCell>
                <TableCell sx={{ width: 60 }} />
              </TableRow>
            </TableHead>
            <TableBody>
              {Object.entries(weights).map(([nodeType, weight]) => (
                <TableRow key={nodeType} hover>
                  <TableCell>{nodeType}</TableCell>
                  <TableCell align="right" sx={{ fontVariantNumeric: "tabular-nums" }}>
                    {weight}
                  </TableCell>
                  <TableCell align="right">
                    <IconButton
                      size="small"
                      aria-label={`Remove ${nodeType}`}
                      onClick={() =>
                        setWeights((prev) => {
                          const next = { ...prev };
                          delete next[nodeType];
                          return next;
                        })
                      }
                    >
                      <DeleteIcon fontSize="small" />
                    </IconButton>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}

        <Stack direction="row" spacing={1.5} alignItems="flex-start">
          <TextField
            size="small"
            label="Node type"
            value={newNodeType}
            onChange={(e) => setNewNodeType(e.target.value)}
            error={duplicate}
            helperText={duplicate ? "Already listed — adding replaces it" : " "}
          />
          <TextField
            size="small"
            label="Weight (1-10)"
            type="number"
            value={newWeight}
            onChange={(e) => setNewWeight(e.target.value)}
            error={weightInvalid}
            helperText={weightInvalid ? "Must be 1-10" : " "}
            sx={{ width: 140 }}
          />
          <Button
            variant="outlined"
            onClick={addRow}
            disabled={!newNodeType.trim() || weightInvalid}
            sx={{ mt: 0.25 }}
          >
            Add
          </Button>
        </Stack>
      </Stack>
    </SettingsPanel>
  );
}

/** Horizontal proportion bar - shows at a glance how the 100 points are split. */
function WeightBar({
  weights,
  order,
}: {
  weights: Record<string, number>;
  order: string[];
}) {
  const total = order.reduce((sum, key) => sum + (weights[key] ?? 0), 0);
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

function WeightEditor({
  config,
  weights,
  onChange,
  onReset,
}: {
  config: ScoringConfig;
  weights: Record<string, number>;
  onChange: (key: string, value: number) => void;
  onReset: () => void;
}) {
  const order = config.signals.map((s) => s.key);
  const total = order.reduce((sum, key) => sum + (weights[key] ?? 0), 0);

  return (
    <Stack spacing={2}>
      <WeightBar weights={weights} order={order} />
      <Stack direction="row" alignItems="center" spacing={1}>
        <Typography variant="body2" color="text.secondary">
          Total
        </Typography>
        <Chip
          size="small"
          label={`${total.toFixed(0)} pts`}
          color={Math.abs(total - 100) < 0.01 ? "default" : "warning"}
        />
        <Typography variant="caption" color="text.secondary">
          {Math.abs(total - 100) < 0.01
            ? "scores land on a natural 0-100 scale"
            : "weights are not rescaled - the score is simply capped at 100"}
        </Typography>
        <Box sx={{ flexGrow: 1 }} />
        <Button size="small" onClick={onReset}>
          Reset to recommended
        </Button>
      </Stack>
      <Divider />
      {config.signals.map((signal) => (
        <Box key={signal.key}>
          <Stack direction="row" alignItems="center" spacing={2}>
            <Box
              sx={{
                width: 10,
                height: 10,
                borderRadius: "50%",
                bgcolor: SIGNAL_COLOR[signal.key] ?? "grey.500",
                flexShrink: 0,
              }}
            />
            <Typography sx={{ minWidth: 210 }}>{signal.label}</Typography>
            <Slider
              size="small"
              value={weights[signal.key] ?? 0}
              min={0}
              max={60}
              step={1}
              onChange={(_, value) => onChange(signal.key, value as number)}
              sx={{ flexGrow: 1, maxWidth: 320 }}
            />
            <TextField
              size="small"
              type="number"
              value={weights[signal.key] ?? 0}
              onChange={(e) => onChange(signal.key, Number(e.target.value))}
              inputProps={{ min: 0, max: 100, step: 1 }}
              sx={{ width: 90 }}
            />
          </Stack>
          <Typography variant="caption" color="text.secondary" sx={{ pl: 4, display: "block" }}>
            {signal.help}
          </Typography>
        </Box>
      ))}
    </Stack>
  );
}

/** "Try it" panel - scores a hypothetical finding through the real backend scorer. */
function PreviewPanel({
  config,
  weights,
  noEvidenceWeights,
}: {
  config: ScoringConfig;
  weights: Record<string, number>;
  noEvidenceWeights: Record<string, number>;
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
        </Stack>
      </SettingsPanel>

      <NodeTypeCriticalityPanel />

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
        />
      </SettingsPanel>
    </Stack>
  );
}
