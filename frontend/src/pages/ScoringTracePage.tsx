import { useMemo, useState } from "react";
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Alert,
  Box,
  Button,
  Chip,
  Divider,
  LinearProgress,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import ExpandMoreIcon from "@mui/icons-material/ExpandMore";
import CloudDownloadIcon from "@mui/icons-material/CloudDownload";
import SmartToyIcon from "@mui/icons-material/SmartToy";
import CalculateIcon from "@mui/icons-material/Calculate";
import { DataGrid, GridColDef } from "@mui/x-data-grid";
import { useMutation, useQuery } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import {
  PriorityTrace,
  TraceStep,
  UniqueVulnerability,
  listUniqueVulnerabilities,
  previewPriorityTrace,
} from "../api/client";
import { badgeInk } from "../theme/stitch";
import { severityColor } from "../theme/theme";
import { PRIORITY_BUCKET_COLOR } from "../theme/chartPalette";

const CATEGORY_META: Record<TraceStep["category"], { label: string; color: string; Icon: typeof SmartToyIcon }> = {
  feed: { label: "Feed", color: "#2f81f7", Icon: CloudDownloadIcon },
  ai: { label: "AI", color: "#a371f7", Icon: SmartToyIcon },
  compute: { label: "Compute", color: "#3fb950", Icon: CalculateIcon },
};

function fmtMs(ms: number): string {
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
  return `${Math.round(ms)} ms`;
}

/** A pretty-printed JSON block for a step's params/result (minus the bulky AI prompt/response,
 *  which get their own panel). */
function JsonBlock({ value }: { value: unknown }) {
  return (
    <Box
      component="pre"
      sx={{
        m: 0,
        p: 1.5,
        bgcolor: "rgba(127,127,127,0.08)",
        borderRadius: 1,
        fontSize: 12,
        fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
        whiteSpace: "pre-wrap",
        wordBreak: "break-word",
        overflowX: "auto",
      }}
    >
      {JSON.stringify(value, null, 2)}
    </Box>
  );
}

function StepRow({ step, maxMs }: { step: TraceStep; maxMs: number }) {
  const meta = CATEGORY_META[step.category] ?? CATEGORY_META.compute;
  const { Icon } = meta;
  // The AI step carries prompt/raw_response in result; keep those out of the summary JSON,
  // they render in the dedicated AI panel below.
  const summary = { ...step.result };
  delete (summary as Record<string, unknown>).prompt;
  delete (summary as Record<string, unknown>).raw_response;

  return (
    <Accordion disableGutters sx={{ "&:before": { display: "none" } }}>
      <AccordionSummary expandIcon={<ExpandMoreIcon />}>
        <Box sx={{ display: "flex", alignItems: "center", gap: 1.5, width: "100%", pr: 2 }}>
          <Icon sx={{ color: meta.color, fontSize: 20 }} />
          <Chip label={meta.label} size="small" sx={{ bgcolor: meta.color, color: badgeInk(meta.color) }} />
          <Typography sx={{ fontWeight: 600, flexShrink: 0 }}>{step.name}</Typography>
          <Box sx={{ flex: 1, mx: 1 }}>
            <LinearProgress
              variant="determinate"
              value={maxMs > 0 ? Math.min(100, (step.elapsed_ms / maxMs) * 100) : 0}
              sx={{ height: 6, borderRadius: 3, "& .MuiLinearProgress-bar": { bgcolor: meta.color } }}
            />
          </Box>
          <Typography variant="body2" color="text.secondary" sx={{ minWidth: 72, textAlign: "right" }}>
            {fmtMs(step.elapsed_ms)}
          </Typography>
        </Box>
      </AccordionSummary>
      <AccordionDetails>
        <Stack spacing={1.5}>
          <Box>
            <Typography variant="caption" color="text.secondary">
              Parameters passed
            </Typography>
            <JsonBlock value={step.params} />
          </Box>
          <Box>
            <Typography variant="caption" color="text.secondary">
              Result
            </Typography>
            <JsonBlock value={summary} />
          </Box>
        </Stack>
      </AccordionDetails>
    </Accordion>
  );
}

function AiCallPanel({ steps }: { steps: TraceStep[] }) {
  const ai = steps.find((s) => s.category === "ai");
  if (!ai) return null;
  const r = ai.result as Record<string, unknown>;
  const prompt = r.prompt as string | undefined;
  const rawResponse = r.raw_response as string | undefined;
  const available = prompt != null || rawResponse != null;

  return (
    <Box className="panel" sx={{ p: 2, border: "1px solid rgba(127,127,127,0.2)", borderRadius: 2 }}>
      <Typography variant="overline" color="text.secondary">
        AI call (Ollama)
      </Typography>
      {!available ? (
        <Alert severity="warning" sx={{ mt: 1 }}>
          The AI tier produced no output (model unreachable or disabled) — the deterministic
          heuristic was used instead. Check AI Settings.
        </Alert>
      ) : (
        <Stack spacing={1.5} sx={{ mt: 1 }}>
          <Box sx={{ display: "flex", gap: 1, flexWrap: "wrap" }}>
            {r.model != null && <Chip size="small" label={`model: ${String(r.model)}`} />}
            {r.base_url != null && <Chip size="small" label={`host: ${String(r.base_url)}`} />}
            {r.options != null && (
              <Chip size="small" label={`options: ${JSON.stringify(r.options)}`} />
            )}
            {r.elapsed_ms != null && <Chip size="small" label={`took ${fmtMs(Number(r.elapsed_ms))}`} />}
          </Box>
          <Accordion disableGutters defaultExpanded sx={{ "&:before": { display: "none" } }}>
            <AccordionSummary expandIcon={<ExpandMoreIcon />}>
              <Typography sx={{ fontWeight: 600 }}>Prompt sent to the model</Typography>
            </AccordionSummary>
            <AccordionDetails>
              <JsonBlock value={prompt} />
            </AccordionDetails>
          </Accordion>
          <Accordion disableGutters sx={{ "&:before": { display: "none" } }}>
            <AccordionSummary expandIcon={<ExpandMoreIcon />}>
              <Typography sx={{ fontWeight: 600 }}>Raw model response</Typography>
            </AccordionSummary>
            <AccordionDetails>
              <JsonBlock value={rawResponse} />
            </AccordionDetails>
          </Accordion>
        </Stack>
      )}
    </Box>
  );
}

function ScoreBreakdownPanel({ trace }: { trace: PriorityTrace }) {
  const breakdown = trace.score_breakdown ?? {};
  const contributions = (breakdown.contributions ?? []).slice().sort((a, b) => b.points - a.points);
  const scored = trace.risk_score ?? breakdown.score;
  const bucketColor = PRIORITY_BUCKET_COLOR[trace.priority_bucket] ?? "#5c6470";

  return (
    <Box className="panel" sx={{ p: 2, border: "1px solid rgba(127,127,127,0.2)", borderRadius: 2 }}>
      <Typography variant="overline" color="text.secondary">
        Final score
      </Typography>
      <Box sx={{ display: "flex", alignItems: "center", gap: 1, flexWrap: "wrap", mt: 1 }}>
        <Chip
          label={trace.priority_bucket}
          sx={{ bgcolor: bucketColor, color: badgeInk(bucketColor), fontWeight: 600 }}
        />
        <Chip variant="outlined" label={trace.priority_source.replace(/_/g, " ")} />
        {scored != null && <Chip variant="outlined" label={`risk score ${Math.round(scored)}/100`} />}
        {trace.ai_risk_score != null && (
          <Chip variant="outlined" label={`AI risk ${trace.ai_risk_score}/100`} />
        )}
        {trace.is_kev && <Chip color="error" label="CISA KEV" />}
      </Box>

      {contributions.length > 0 && (
        <Box sx={{ mt: 2 }}>
          <Typography variant="caption" color="text.secondary">
            Score contributions
          </Typography>
          <Stack spacing={0.75} sx={{ mt: 0.5 }}>
            {contributions.map((c) => (
              <Box key={c.key} sx={{ display: "grid", gridTemplateColumns: "180px 1fr auto", gap: 1, alignItems: "center" }} title={`${c.label}: ${c.detail}`}>
                <Typography variant="body2" color="text.secondary" noWrap>
                  {c.label}
                </Typography>
                <LinearProgress
                  variant="determinate"
                  value={Math.min(c.normalized * 100, 100)}
                  sx={{ height: 6, borderRadius: 3 }}
                />
                <Typography variant="body2" sx={{ whiteSpace: "nowrap", fontWeight: 600 }}>
                  {c.points.toFixed(0)}
                  <Typography component="span" variant="body2" color="text.secondary" sx={{ fontWeight: 400 }}>
                    /{c.weight.toFixed(0)}
                  </Typography>
                </Typography>
              </Box>
            ))}
          </Stack>
        </Box>
      )}

      {trace.priority_rationale && (
        <Box sx={{ mt: 2 }}>
          <Typography variant="caption" color="text.secondary">
            Rationale
          </Typography>
          <Typography variant="body2" sx={{ mt: 0.5 }}>
            {trace.priority_rationale}
          </Typography>
        </Box>
      )}
    </Box>
  );
}

export function ScoringTracePage() {
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const { data, isLoading } = useQuery({
    queryKey: ["scoring-trace-groups", search],
    queryFn: () => listUniqueVulnerabilities({ search: search || undefined }, 500, 0),
  });

  const traceMutation = useMutation({
    mutationFn: (groupId: string) => previewPriorityTrace(groupId),
  });

  const trace = traceMutation.data;
  const maxMs = useMemo(
    () => (trace ? Math.max(...trace.steps.map((s) => s.elapsed_ms), 1) : 1),
    [trace]
  );

  const columns: GridColDef<UniqueVulnerability>[] = [
    { field: "vulnerability_name", headerName: "Vulnerability", flex: 2, minWidth: 220 },
    {
      field: "max_severity",
      headerName: "Severity",
      width: 110,
      renderCell: (params) => (
        <Chip
          label={params.value}
          size="small"
          sx={{ bgcolor: severityColor[params.value as string] ?? "#5c6470", color: badgeInk(severityColor[params.value as string] ?? "#5c6470") }}
        />
      ),
    },
    { field: "node_type", headerName: "Node Type", width: 130 },
    { field: "host_count", headerName: "Hosts", width: 90, type: "number" },
    {
      field: "priority_bucket",
      headerName: "Current bucket",
      width: 130,
      renderCell: (params) =>
        params.value ? (
          <Chip
            label={params.value}
            size="small"
            sx={{ bgcolor: PRIORITY_BUCKET_COLOR[params.value as string] ?? "#5c6470", color: badgeInk(PRIORITY_BUCKET_COLOR[params.value as string] ?? "#5c6470") }}
          />
        ) : (
          "unscored"
        ),
    },
  ];

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Scoring Trace"
        description={
          "A testing / demo view of the real prioritization pipeline for one vulnerability. " +
          "Pick a vulnerability and run it: it scores that single item through the exact " +
          "production path — SOP rules, the exploit-intel feeds (CISA KEV, EPSS, exploit " +
          "intel, NVD/CWE), then the on-prem AI model — WITHOUT persisting the result, and " +
          "shows every call in order with the parameters passed, a result summary, the exact " +
          "AI prompt and raw response, and how long each call took. One live model call, so " +
          "expect roughly 1–2 minutes."
        }
      />

      <TextField
        label="Search vulnerability name"
        value={search}
        onChange={(e) => setSearch(e.target.value)}
        sx={{ minWidth: 320, maxWidth: 420 }}
      />

      <Box sx={{ height: 420, width: "100%" }}>
        <DataGrid
          rows={data?.items ?? []}
          columns={columns}
          loading={isLoading}
          rowSelectionModel={selectedId ? [selectedId] : []}
          onRowSelectionModelChange={(model) => setSelectedId((model as string[])[0] ?? null)}
          initialState={{ pagination: { paginationModel: { pageSize: 25 } } }}
          pageSizeOptions={[10, 25, 50, 100]}
        />
      </Box>

      <Box>
        <Button
          variant="contained"
          disabled={!selectedId || traceMutation.isPending}
          onClick={() => selectedId && traceMutation.mutate(selectedId)}
        >
          {traceMutation.isPending ? "Running trace…" : "Run trace"}
        </Button>
        {traceMutation.isPending && (
          <Typography variant="caption" color="text.secondary" display="block" sx={{ mt: 1 }}>
            Running the live pipeline (one model call) — this can take 1–2 minutes.
          </Typography>
        )}
      </Box>

      {traceMutation.isPending && <LinearProgress />}

      {traceMutation.isError && (
        <Alert severity="error">{(traceMutation.error as Error).message}</Alert>
      )}

      {trace && (
        <Stack spacing={2}>
          <Divider />
          <Box sx={{ display: "flex", alignItems: "baseline", gap: 1, flexWrap: "wrap" }}>
            <Typography variant="h6">{trace.vulnerability_name}</Typography>
            <Chip size="small" label={`${trace.steps.length} calls`} />
            <Chip size="small" label={`total ${fmtMs(trace.total_elapsed_ms)}`} />
          </Box>

          <Box className="panel" sx={{ p: 2, border: "1px solid rgba(127,127,127,0.2)", borderRadius: 2 }}>
            <Typography variant="overline" color="text.secondary">
              Call timeline (feeds → AI → score)
            </Typography>
            <Box sx={{ mt: 1 }}>
              {trace.steps.map((s, i) => (
                <StepRow key={`${s.name}-${i}`} step={s} maxMs={maxMs} />
              ))}
            </Box>
          </Box>

          <AiCallPanel steps={trace.steps} />
          <ScoreBreakdownPanel trace={trace} />
        </Stack>
      )}
    </Stack>
  );
}
