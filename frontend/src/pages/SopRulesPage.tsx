import { useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  IconButton,
  LinearProgress,
  MenuItem,
  Paper,
  Select,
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
import ArrowForwardIcon from "@mui/icons-material/ArrowForward";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import { SeverityBadge } from "../components/ui/Badges";
import {
  SopRule,
  createSopRule,
  deleteSopRule,
  listSopRules,
  updateSopRule,
} from "../api/client";

/**
 * SOP rules — the house policy that re-rates the scanner's severity.
 *
 * What a rule actually does, and the reason this page is worded the way it is: at ingestion
 * (app/ingestion/pipeline.py) every finding gets a severity normalized from the Nessus
 * severity column and its CVSS. If a rule matches, that severity is *replaced* by the rule's
 * severity, and the finding keeps a record of both — so the page talks about "override the
 * scanner's severity", not about buckets.
 *
 * What a rule does NOT do: it does not decide the remediation ranking. Risk score, exploit
 * evidence, EPSS/KEV and the AI tiers keep running exactly as they do for every other
 * vulnerability (app/prioritization/pipeline.py) — they simply run on the severity the rule
 * set. An analyst asking "will this rule bypass scoring?" needs that answer on the page, so
 * it is on the page.
 */

/** match_type -> how it reads in a sentence, and what the value is matched against. */
const MATCH_TYPES: { value: string; label: string; help: string; placeholder: string }[] = [
  {
    value: "vulnerability_name_contains",
    label: "Vulnerability name contains",
    help: "Case-insensitive substring of the plugin/vulnerability name. The usual choice: it re-rates a whole family of findings in one rule.",
    placeholder: "e.g. Diameter",
  },
  {
    value: "cve",
    label: "CVE is",
    help: "Exact match against any CVE listed on the finding.",
    placeholder: "e.g. CVE-2024-3400",
  },
  {
    value: "plugin_id",
    label: "Nessus plugin ID is",
    help: "Exact match against the scanner's plugin ID — the narrowest rule you can write.",
    placeholder: "e.g. 156032",
  },
  {
    value: "cpe_product",
    label: "CPE product is",
    help: "Exact match against the software product parsed out of the finding's CPE.",
    placeholder: "e.g. openssl",
  },
];

/**
 * The severities a rule may assign. These are the four the platform's scale carries here —
 * `info` is deliberately absent: the prioritization tier that reads this value
 * (app/prioritization/scoring.py) has no info rank, so a rule set to info would change the
 * severity and then be silently ignored downstream. Suppressing noise is a filtering job,
 * not a severity-override job.
 */
const SEVERITIES = ["critical", "high", "medium", "low"];

function matchTypeLabel(value: string): string {
  return MATCH_TYPES.find((t) => t.value === value)?.label ?? value;
}

function RuleRow({ rule }: { rule: SopRule }) {
  const queryClient = useQueryClient();

  const updateMutation = useMutation({
    mutationFn: (patch: Partial<SopRule>) => updateSopRule(rule.id, patch),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["sop-rules"] }),
  });

  const deleteMutation = useMutation({
    mutationFn: () => deleteSopRule(rule.id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["sop-rules"] }),
  });

  return (
    <TableRow hover sx={{ opacity: rule.is_active ? 1 : 0.55 }}>
      <TableCell align="right" sx={{ fontVariantNumeric: "tabular-nums" }}>
        {rule.priority}
      </TableCell>
      {/* console.css sets `tbody td{white-space:nowrap}` on the bare element, which reaches
          MUI's tables too — a rationale is a sentence and has to wrap, so this cell opts out. */}
      <TableCell sx={{ whiteSpace: "normal", verticalAlign: "top", py: 1.5 }}>
        <Typography variant="body2" sx={{ fontWeight: 500 }}>
          {rule.name}
        </Typography>
        {rule.rationale && (
          <Typography
            variant="caption"
            color="text.secondary"
            sx={{ display: "block", mt: 0.25, lineHeight: 1.5 }}
          >
            {rule.rationale}
          </Typography>
        )}
      </TableCell>
      <TableCell sx={{ verticalAlign: "top", py: 1.5 }}>
        <Typography variant="caption" color="text.secondary" sx={{ display: "block" }}>
          {matchTypeLabel(rule.match_type)}
        </Typography>
        <Typography variant="body2" className="mono">
          {rule.match_value}
        </Typography>
      </TableCell>
      <TableCell sx={{ verticalAlign: "top", py: 1.5 }}>
        <Stack direction="row" spacing={0.75} alignItems="center">
          <Typography variant="caption" color="text.secondary">
            scanner
          </Typography>
          <ArrowForwardIcon sx={{ fontSize: 14, color: "text.disabled" }} />
          <SeverityBadge value={rule.priority_bucket} />
        </Stack>
      </TableCell>
      <TableCell align="right" sx={{ fontVariantNumeric: "tabular-nums" }}>
        <Tooltip
          title={
            rule.matched_finding_count > 0
              ? "Findings this rule has re-rated across the uploads done so far."
              : "No ingested finding has matched this rule yet. It applies to the next upload."
          }
        >
          <Typography variant="body2" color={rule.matched_finding_count ? "text.primary" : "text.disabled"}>
            {rule.matched_finding_count.toLocaleString()}
          </Typography>
        </Tooltip>
      </TableCell>
      <TableCell align="center">
        <Switch
          checked={rule.is_active}
          size="small"
          inputProps={{ "aria-label": `Rule ${rule.name} active` }}
          onChange={(e) => updateMutation.mutate({ is_active: e.target.checked })}
        />
      </TableCell>
      <TableCell align="right">
        <IconButton
          size="small"
          aria-label={`Delete rule ${rule.name}`}
          onClick={() => deleteMutation.mutate()}
        >
          <DeleteIcon fontSize="small" />
        </IconButton>
      </TableCell>
    </TableRow>
  );
}

function AddRuleForm() {
  const queryClient = useQueryClient();
  const [name, setName] = useState("");
  const [matchType, setMatchType] = useState("vulnerability_name_contains");
  const [matchValue, setMatchValue] = useState("");
  const [severity, setSeverity] = useState("high");
  const [rationale, setRationale] = useState("");
  const [priority, setPriority] = useState(100);
  const [error, setError] = useState<string | null>(null);

  const selected = MATCH_TYPES.find((t) => t.value === matchType);

  const createMutation = useMutation({
    mutationFn: () =>
      createSopRule({
        name,
        match_type: matchType,
        match_value: matchValue,
        priority_bucket: severity,
        priority,
        rationale: rationale.trim() || null,
        is_active: true,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["sop-rules"] });
      setName("");
      setMatchValue("");
      setRationale("");
      setError(null);
    },
    onError: (e: unknown) => {
      const message =
        (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail ??
        "Failed to create rule";
      setError(message);
    },
  });

  return (
    <Box sx={{ mt: 3, pt: 3, borderTop: "1px solid", borderColor: "divider" }}>
      <Typography variant="h3" component="h3" sx={{ mb: 0.5 }}>
        Add a severity override
      </Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2, maxWidth: "76ch" }}>
        Reads as a sentence: <em>when</em> a finding matches, <em>then</em> its severity
        becomes the one you pick here instead of the scanner's.
      </Typography>
      {error && (
        <Alert severity="error" sx={{ mb: 1.5 }}>
          {error}
        </Alert>
      )}
      <Stack spacing={2}>
        <Stack direction="row" spacing={1.5} alignItems="flex-start" flexWrap="wrap" useFlexGap>
          <TextField
            size="small"
            label="Rule name"
            value={name}
            sx={{ minWidth: 220 }}
            onChange={(e) => setName(e.target.value)}
          />
          <TextField
            size="small"
            type="number"
            label="Evaluation order"
            value={priority}
            sx={{ width: 150 }}
            helperText="Lowest number wins"
            onChange={(e) => setPriority(Number(e.target.value))}
          />
        </Stack>

        <Stack direction="row" spacing={1.5} alignItems="flex-start" flexWrap="wrap" useFlexGap>
          <Typography variant="body2" color="text.secondary" sx={{ pt: 1 }}>
            When
          </Typography>
          <Select
            size="small"
            value={matchType}
            onChange={(e) => setMatchType(e.target.value)}
            inputProps={{ "aria-label": "Match type" }}
            sx={{ minWidth: 240 }}
          >
            {MATCH_TYPES.map((t) => (
              <MenuItem key={t.value} value={t.value}>
                {t.label}
              </MenuItem>
            ))}
          </Select>
          <TextField
            size="small"
            label="Match value"
            value={matchValue}
            placeholder={selected?.placeholder}
            helperText={selected?.help}
            sx={{ minWidth: 280, "& .MuiFormHelperText-root": { maxWidth: "44ch" } }}
            onChange={(e) => setMatchValue(e.target.value)}
          />
        </Stack>

        <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
          <Typography variant="body2" color="text.secondary">
            then override the scanner severity to
          </Typography>
          <Select
            size="small"
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            inputProps={{ "aria-label": "Override severity" }}
            sx={{ minWidth: 140 }}
          >
            {SEVERITIES.map((b) => (
              <MenuItem key={b} value={b}>
                {b}
              </MenuItem>
            ))}
          </Select>
        </Stack>

        <TextField
          size="small"
          label="Why (shown on every finding this rule re-rates)"
          value={rationale}
          multiline
          minRows={2}
          onChange={(e) => setRationale(e.target.value)}
          sx={{ maxWidth: 720 }}
        />

        <Box>
          <Button
            variant="contained"
            disabled={!name || !matchValue || createMutation.isPending}
            onClick={() => createMutation.mutate()}
          >
            Add override
          </Button>
        </Box>
      </Stack>
    </Box>
  );
}

export function SopRulesPage() {
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["sop-rules"],
    queryFn: listSopRules,
  });
  const rules = (data ?? []) as SopRule[];
  const activeCount = rules.filter((r) => r.is_active).length;

  return (
    <Stack spacing={3}>
      <PageHeader
        title="SOP severity overrides"
        description={
          "House policy for re-rating what the scanner said. When a finding matches an " +
          "active rule, the severity Nessus gave it is replaced by the rule's severity at " +
          "ingestion — the original is kept alongside it. Rules are evaluated in order and " +
          "the first match wins."
        }
        meta={
          <Chip
            size="small"
            label={
              rules.length === 0
                ? "No overrides"
                : `${activeCount} active of ${rules.length}`
            }
          />
        }
      />

      <Alert severity="info" icon={false} sx={{ maxWidth: "88ch" }}>
        <Typography variant="body2">
          <strong>An override changes severity only.</strong> Everything else about
          prioritization is unchanged: risk score, exploit and KEV evidence, EPSS and the AI
          ranking tiers all still run, on the severity the rule set. A rule is how you say
          "on our network this is critical whatever CVSS thinks" — not a way to skip ranking.
        </Typography>
      </Alert>

      {isError && (
        <Alert severity="error">Failed to load SOP rules: {(error as Error).message}</Alert>
      )}

      <Paper variant="outlined" sx={{ p: 3 }}>
        {isLoading && <LinearProgress aria-label="Loading SOP rules" sx={{ mb: 2 }} />}
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell align="right" sx={{ width: 72 }}>
                Order
              </TableCell>
              <TableCell sx={{ width: "42%" }}>Rule</TableCell>
              <TableCell>When a finding matches</TableCell>
              <TableCell sx={{ width: 190 }}>Severity becomes</TableCell>
              <TableCell align="right" sx={{ width: 100 }}>
                Re-rated
              </TableCell>
              <TableCell align="center" sx={{ width: 80 }}>
                Active
              </TableCell>
              <TableCell align="right" sx={{ width: 72 }}>
                Delete
              </TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {!isLoading && rules.length === 0 && (
              <TableRow>
                <TableCell colSpan={7} sx={{ py: 5, textAlign: "center" }}>
                  <Typography variant="body2" color="text.secondary">
                    No severity overrides yet — add one below and it applies to the next scan
                    upload.
                  </Typography>
                </TableCell>
              </TableRow>
            )}
            {!isLoading &&
              rules.map((rule) => <RuleRow key={rule.id} rule={rule} />)}
          </TableBody>
        </Table>
        <AddRuleForm />
      </Paper>
    </Stack>
  );
}
