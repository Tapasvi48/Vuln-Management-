import { useEffect, useRef, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  Drawer,
  IconButton,
  Link,
  Paper,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Typography,
} from "@mui/material";
import CloseIcon from "@mui/icons-material/Close";
import { Link as RouterLink, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import { SandboxVuln, getBatchResults, getBatchStatus, prioritizeBatch } from "../api/sandbox";

/** Statuses where a background phase is in flight (keep polling). */
const IN_FLIGHT = new Set(["enriching", "prioritizing", "running"]);
import { PriorityBadge, RiskScore, StatusBadge } from "../components/ui/Badges";
import { COLOR, SEVERITY_BADGE } from "../theme/stitch";

/** AI belief about real-world exploitation - label + solid badge fill (Stitch ramp). */
const EXPLOIT_BADGE: Record<string, { label: string; color: string }> = {
  known_exploited: { label: "Known exploited", color: SEVERITY_BADGE.critical },
  poc_or_exploit_likely: { label: "Exploit/PoC likely", color: SEVERITY_BADGE.high },
  no_known_exploit: { label: "No known exploit", color: SEVERITY_BADGE.low },
  unknown: { label: "AI: unknown", color: "#94a3b8" },
};

function ExploitBadge({ value }: { value: string | null }) {
  const meta = value ? EXPLOIT_BADGE[value] : undefined;
  if (!meta) return <Typography variant="body2" color="text.disabled">—</Typography>;
  return <StatusBadge label={meta.label} color={meta.color} />;
}

function hostLabel(v: SandboxVuln): string {
  if (v.ip_address && v.host_name) return `${v.ip_address} / ${v.host_name}`;
  return v.ip_address ?? v.host_name ?? "—";
}

/** Lower-confidence rows: nothing resolved to a CVE, or the CVE lookup itself failed. */
function isLowerConfidence(v: SandboxVuln): boolean {
  return v.ai_only || v.resolution_source === "unresolved";
}

/** Live ETA from actual progress: elapsed / done * remaining. */
function etaMinutes(startedAt: number | null, done: number, total: number): number | null {
  if (!startedAt || done <= 0 || total <= 0 || done >= total) return null;
  const elapsedMs = Date.now() - startedAt;
  if (elapsedMs <= 0) return null;
  return Math.max(1, Math.round((elapsedMs / done) * (total - done) / 60000));
}

export function SandboxResultsPage() {
  const { batchId = "" } = useParams<{ batchId: string }>();
  const [selected, setSelected] = useState<SandboxVuln | null>(null);
  const queryClient = useQueryClient();

  // Progress header, polled while a phase is still running.
  const statusQuery = useQuery({
    queryKey: ["sandbox-status", batchId],
    queryFn: () => getBatchStatus(batchId),
    enabled: !!batchId,
    refetchInterval: (query) =>
      IN_FLIGHT.has(query.state.data?.status ?? "") ? 2000 : false,
  });

  const inFlight = IN_FLIGHT.has(statusQuery.data?.status ?? "");

  const resultsQuery = useQuery({
    queryKey: ["sandbox-results", batchId],
    queryFn: () => getBatchResults(batchId),
    enabled: !!batchId,
    // Refetch rows while a phase runs so newly-enriched/scored values stream in.
    refetchInterval: inFlight ? 2500 : false,
  });

  const prioritizeMutation = useMutation({
    mutationFn: () => prioritizeBatch(batchId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["sandbox-status", batchId] });
    },
  });

  const rows = resultsQuery.data ?? [];

  // Sample the clock when the assessment is running so the banner can show an ETA.
  const startTimeRef = useRef<number | null>(null);
  const status = statusQuery.data?.status;
  useEffect(() => {
    if (status === "prioritizing" && startTimeRef.current === null) {
      startTimeRef.current = Date.now();
    } else if (status !== "prioritizing") {
      startTimeRef.current = null;
    }
  }, [status]);

  const doneCount = statusQuery.data?.done_count ?? 0;
  const totalCount = statusQuery.data?.total ?? 0;
  const eta = etaMinutes(startTimeRef.current, doneCount, totalCount);

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Sandbox Results"
        meta={
          statusQuery.data ? (
            <Chip
              label={statusQuery.data.status}
              size="small"
              variant={statusQuery.data.status === "running" ? "outlined" : "filled"}
              color={statusQuery.data.status === "failed" ? "error" : "default"}
            />
          ) : undefined
        }
        description="Ranked assessment of the uploaded sandbox batch - rows sorted by priority bucket then risk score, wearing the same badges as the main vulnerability view."
        actions={
          <Stack direction="row" spacing={1}>
            {statusQuery.data?.status === "ready" && (
              <Button
                variant="contained"
                disabled={prioritizeMutation.isPending}
                onClick={() => prioritizeMutation.mutate()}
              >
                {prioritizeMutation.isPending ? "Starting…" : "Run AI ranking"}
              </Button>
            )}
            <Button variant="outlined" component={RouterLink} to="/sandbox">
              Back to sandbox
            </Button>
          </Stack>
        }
      />

      {inFlight && (
        <Alert severity="info">
          {status === "prioritizing" ? "AI ranking" : "Fetching CVE + feed data"} - {doneCount} of{" "}
          {totalCount} row(s).
          {status === "prioritizing" &&
            (eta !== null
              ? ` About ${eta} min remaining at the current pace.`
              : " An ETA appears once the first row is scored.")}{" "}
          This page refreshes automatically.
        </Alert>
      )}

      {statusQuery.data?.status === "ready" && (
        <Alert severity="info">
          Feeds fetched - CVEs, CVSS, EPSS, KEV and exploit-feed columns below are populated.
          Click "Run AI ranking" to add the priority bucket, AI-exploitability score and remark.
        </Alert>
      )}

      {statusQuery.data?.status === "failed" && (
        <Alert severity="error">
          Assessment failed: {statusQuery.data.error_message ?? "unknown error"}
        </Alert>
      )}

      {resultsQuery.isLoading && (
        <Alert severity="info">Loading results…</Alert>
      )}

      {!resultsQuery.isLoading && rows.length === 0 && (
        <Alert severity="info">No rows in this batch yet.</Alert>
      )}

      {!resultsQuery.isLoading && rows.length > 0 && (
        <Paper variant="outlined" sx={{ overflowX: "auto" }}>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell align="right">Rank</TableCell>
                <TableCell>Vulnerability</TableCell>
                <TableCell>Host / IP</TableCell>
                <TableCell>Node type</TableCell>
                <TableCell>CVEs</TableCell>
                <TableCell align="right">CVSS</TableCell>
                <TableCell align="right">EPSS</TableCell>
                <TableCell>KEV</TableCell>
                <TableCell>Exploit feeds</TableCell>
                <TableCell>Bucket</TableCell>
                <TableCell>Risk</TableCell>
                <TableCell>AI exploitability</TableCell>
                <TableCell>AI remark</TableCell>
                <TableCell>Severity</TableCell>
                <TableCell>Risk (rep)</TableCell>
                <TableCell>Closure</TableCell>
                <TableCell>Timeline</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {rows.map((v, i) => (
                <TableRow
                  key={v.id}
                  hover
                  sx={{ cursor: "pointer" }}
                  onClick={() => setSelected(v)}
                >
                  <TableCell align="right" sx={{ color: "text.secondary", fontVariantNumeric: "tabular-nums" }}>
                    {i + 1}
                  </TableCell>
                  <TableCell>
                    <Stack direction="row" spacing={1} alignItems="center">
                      <Typography variant="body2" sx={{ fontWeight: 500 }}>
                        {v.vulnerability_name}
                      </Typography>
                      {isLowerConfidence(v) && (
                        <Chip label="lower confidence" size="small" variant="outlined" color="warning" />
                      )}
                    </Stack>
                  </TableCell>
                  <TableCell>{hostLabel(v)}</TableCell>
                  <TableCell>{v.node_type || "—"}</TableCell>
                  <TableCell>
                    {v.cve_list.length > 0 ? (
                      <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap>
                        {v.cve_list.slice(0, 3).map((cve) => (
                          <Chip key={cve} label={cve} size="small" variant="outlined" />
                        ))}
                        {v.cve_list.length > 3 && (
                          <Typography variant="caption" color="text.secondary">
                            +{v.cve_list.length - 3}
                          </Typography>
                        )}
                      </Stack>
                    ) : (
                      <Typography variant="body2" color="text.disabled">—</Typography>
                    )}
                  </TableCell>
                  <TableCell align="right" sx={{ fontVariantNumeric: "tabular-nums" }}>
                    {v.max_cvss_v3 ?? "—"}
                  </TableCell>
                  <TableCell align="right" sx={{ fontVariantNumeric: "tabular-nums" }}>
                    {v.epss_score != null ? v.epss_score.toFixed(3) : "—"}
                  </TableCell>
                  <TableCell>
                    {v.is_kev ? (
                      <StatusBadge label="KEV" color={SEVERITY_BADGE.critical} />
                    ) : (
                      <Typography variant="body2" color="text.disabled">—</Typography>
                    )}
                  </TableCell>
                  <TableCell>
                    {v.exploit_sources.length > 0 ? (
                      <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap>
                        {v.exploit_sources.map((src) => (
                          <Chip key={src} label={src.replace(/_/g, " ")} size="small" color="error" variant="outlined" />
                        ))}
                      </Stack>
                    ) : (
                      <Typography variant="body2" color="text.disabled">—</Typography>
                    )}
                  </TableCell>
                  <TableCell><PriorityBadge value={v.priority_bucket} /></TableCell>
                  <TableCell><RiskScore value={v.risk_score} bucket={v.priority_bucket} /></TableCell>
                  <TableCell>
                    <Stack direction="row" spacing={1} alignItems="center">
                      <ExploitBadge value={v.ai_exploitation_assessment} />
                      {v.ai_exploitability_score != null && (
                        <Typography variant="body2" sx={{ fontWeight: 500, fontVariantNumeric: "tabular-nums" }}>
                          {Math.round(v.ai_exploitability_score)}
                        </Typography>
                      )}
                    </Stack>
                  </TableCell>
                  <TableCell sx={{ maxWidth: 260 }}>
                    <Typography
                      variant="body2"
                      color="text.secondary"
                      sx={{
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        display: "-webkit-box",
                        WebkitLineClamp: 2,
                        WebkitBoxOrient: "vertical",
                      }}
                    >
                      {v.ai_rationale ?? "—"}
                    </Typography>
                  </TableCell>
                  <TableCell>{v.reporter_severity ?? "—"}</TableCell>
                  <TableCell>{v.reporter_risk ?? "—"}</TableCell>
                  <TableCell>{v.closure_action_plan ?? "—"}</TableCell>
                  <TableCell>{v.timeline ?? "—"}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Paper>
      )}

      <Drawer
        anchor="right"
        open={selected !== null}
        onClose={() => setSelected(null)}
        PaperProps={{ sx: { width: { xs: "100%", sm: 480 }, bgcolor: COLOR.surfaceContainerLow } }}
      >
        {selected && (
          <Box sx={{ p: 3 }}>
            <Stack direction="row" spacing={1} alignItems="flex-start" sx={{ mb: 2 }}>
              <Stack spacing={1} sx={{ flexGrow: 1, minWidth: 0 }}>
                <Typography variant="h2" component="h2" sx={{ wordBreak: "break-word" }}>
                  {selected.vulnerability_name}
                </Typography>
                <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
                  <PriorityBadge value={selected.priority_bucket} />
                  <ExploitBadge value={selected.ai_exploitation_assessment} />
                  {selected.is_kev && (
                    <StatusBadge label="KEV" color={SEVERITY_BADGE.critical} />
                  )}
                  {isLowerConfidence(selected) && (
                    <Chip label="lower confidence" size="small" variant="outlined" color="warning" />
                  )}
                </Stack>
              </Stack>
              <IconButton aria-label="Close" onClick={() => setSelected(null)}>
                <CloseIcon />
              </IconButton>
            </Stack>

            <Stack spacing={1} sx={{ mb: 2 }}>
              <Typography variant="caption" color="text.secondary">
                Host / IP
              </Typography>
              <Typography variant="body2">{hostLabel(selected)}</Typography>
              <Typography variant="caption" color="text.secondary">
                Node type
              </Typography>
              <Typography variant="body2">{selected.node_type || "—"}</Typography>
              <Typography variant="caption" color="text.secondary">
                Resolved CVEs
              </Typography>
              <Typography variant="body2">
                {selected.cve_list.length > 0
                  ? selected.cve_list.join(", ")
                  : "none resolved (AI-only)"}
              </Typography>
              <Typography variant="caption" color="text.secondary">
                CVSS v3 / EPSS
              </Typography>
              <Typography variant="body2">
                {selected.max_cvss_v3 ?? "—"} /{" "}
                {selected.epss_score != null ? selected.epss_score.toFixed(3) : "—"}
              </Typography>
              <Typography variant="caption" color="text.secondary">
                Reporter severity / risk
              </Typography>
              <Typography variant="body2">
                {selected.reporter_severity ?? "—"} / {selected.reporter_risk ?? "—"}
              </Typography>
              {selected.closure_action_plan && (
                <>
                  <Typography variant="caption" color="text.secondary">
                    Closure action plan
                  </Typography>
                  <Typography variant="body2">{selected.closure_action_plan}</Typography>
                </>
              )}
              {selected.timeline && (
                <>
                  <Typography variant="caption" color="text.secondary">
                    Timeline
                  </Typography>
                  <Typography variant="body2">{selected.timeline}</Typography>
                </>
              )}
            </Stack>

            <Stack spacing={1} sx={{ mb: 2 }}>
              <Typography variant="caption" color="text.secondary">
                AI exploitability (0-100) / feed risk score
              </Typography>
              <Typography variant="body2">
                {selected.ai_exploitability_score != null ? Math.round(selected.ai_exploitability_score) : "—"}
                {" / "}
                {selected.risk_score != null ? Math.round(selected.risk_score) : "—"}
              </Typography>
            </Stack>

            <Typography variant="h3" component="h3" sx={{ mb: 1 }}>
              AI rationale
            </Typography>
            <Typography variant="body2" sx={{ mb: 2 }}>
              {selected.ai_rationale ?? "No AI rationale (Ollama unavailable)."}
            </Typography>

            {Object.keys(selected.exploit_links).length > 0 && (
              <>
                <Typography variant="h3" component="h3" sx={{ mb: 1 }}>
                  References
                </Typography>
                <Stack spacing={0.5} sx={{ mb: 2 }}>
                  {Object.entries(selected.exploit_links).map(([source, urls]) =>
                    urls.slice(0, 3).map((url) => (
                      <Typography key={url} variant="caption" sx={{ display: "block" }}>
                        <Link
                          href={url}
                          target="_blank"
                          rel="noopener noreferrer"
                          sx={{ wordBreak: "break-all" }}
                        >
                          {source.replace(/_/g, " ")}: {url}
                        </Link>
                      </Typography>
                    ))
                  )}
                </Stack>
              </>
            )}

            <Typography variant="h3" component="h3" sx={{ mb: 1 }}>
              Score breakdown
            </Typography>
            <Box
              component="pre"
              sx={{
                maxHeight: 240,
                overflow: "auto",
                p: 1.5,
                borderRadius: 1,
                bgcolor: COLOR.surfaceContainerHigh,
                fontSize: 12,
                lineHeight: 1.5,
                fontFamily: "ui-monospace, monospace",
                whiteSpace: "pre-wrap",
              }}
            >
              {JSON.stringify(selected.score_breakdown ?? {}, null, 2)}
            </Box>

            {selected.assess_error && (
              <Alert severity="warning" sx={{ mt: 2 }}>
                Partial: {selected.assess_error}
              </Alert>
            )}
          </Box>
        )}
      </Drawer>
    </Stack>
  );
}
