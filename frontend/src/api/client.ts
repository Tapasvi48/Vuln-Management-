import axios from "axios";

export const apiClient = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL || "http://localhost:8000",
});

export interface ScanImport {
  id: string;
  lob_id: string | null;
  filename: string;
  file_format: string;
  status: string;
  error_message: string | null;
  finding_count: number;
  groups_total: number | null;
  groups_prioritized: number | null;
  uploaded_at: string;
}

export interface Finding {
  id: string;
  host_ip: string | null;
  host_fqdn: string | null;
  mac_address: string | null;
  vulnerability_name: string;
  normalized_severity: string;
  /** SOP rule that overrode the scanner severity at ingestion, and the badge copy for the
   *  Raw findings table. severity_overridden true means normalized_severity is the rule's
   *  target bucket and original_normalized_severity is the pre-override value. */
  sop_rule_name: string | null;
  severity_overridden: boolean;
  original_normalized_severity: string | null;
  cvss_v3_score: number | null;
  cvss_v2_score: number | null;
  vpr_score: number | null;
  exploit_available: boolean | null;
  primary_cve: string | null;
  oem_vendor: string | null;
  software_product: string | null;
  software_version: string | null;
  // Remaining default scan-template fields. Some are real raw_finding columns, the rest are
  // read back out of raw_row by the API - see backend/app/schemas/findings.py.
  plugin_id: string | null;
  plugin_name: string | null;
  protocol: string | null;
  port: string | null;
  plugin_output: string | null;
  description: string | null;
  /** "Steps to Remediate" in the scan template. */
  solution: string | null;
  cpe: string | null;
  cve_list: string[];
  exploit_ease: string | null;
  cvss_v2_temporal_score: number | null;
  cvss_v3_temporal_score: number | null;
  cvss_v2_vector: string | null;
  cvss_v3_vector: string | null;
  // Inventory-sourced classification stamped onto the host by the inventory match.
  node_type: string | null;
  owner: string | null;
  lob: string | null;
  /** Every other inventory template field, keyed by field_key (host_asset.custom_fields). */
  host_custom_fields: Record<string, unknown>;
  raw_row: Record<string, unknown>;
}

export interface FindingListResponse {
  total: number;
  items: Finding[];
}

/** One weighted signal's contribution to a group's risk score. */
export interface SignalContribution {
  key: string;
  label: string;
  /** Points available to this signal under the current weights. */
  weight: number;
  /** 0..1 — how much of that weight this finding earned. */
  normalized: number;
  points: number;
  /** The raw value behind the number, e.g. "In CISA KEV catalog", "percentile 1.000". */
  detail: string;
}

/** AI-generated remediation for one group. Empty object until generated. */
export interface Remediation {
  fix_availability?: "fix_available" | "mitigation_only" | "no_fix_known" | "unknown";
  /** First release containing the fix, when the model knows it. */
  fixed_version?: string | null;
  summary?: string;
  steps?: string[];
  caveats?: string | null;
  confidence?: "high" | "medium" | "low";
  /** Where a human should confirm this — a source name, never a fabricated URL. */
  verify_at?: string | null;
  /** Which inputs produced it: model_knowledge, scanner_solution, and later web_search. */
  sources_used?: string[];
}

export interface ScoreBreakdown {
  score?: number;
  bucket?: string;
  contributions?: SignalContribution[];
  evidence_tier?: string | null;
  evidence_strength?: number;
}

export interface UniqueVulnerability {
  id: string;
  dedup_key: string;
  group_key: string;
  node_type: string;
  vulnerability_name: string;
  oem_vendor: string | null;
  software_product: string | null;
  software_version: string | null;
  lob: string;
  owner: string | null;
  max_severity: string;
  max_cvss_v3: number | null;
  max_cvss_v2: number | null;
  cve_list: string[];
  cwe_ids: string[];
  epss_score: number | null;
  is_kev: boolean;
  priority_bucket: string | null;
  priority_source: string;
  priority_rationale: string | null;
  /** Deterministic 0-100 weighted score from the signals on Settings → Scoring. Always
   *  populated after a prioritization run, unlike ai_risk_score. */
  risk_score: number | null;
  ai_risk_score: number | null;
  /** The per-signal arithmetic behind risk_score — what the reader needs to answer "why
   *  is this scored 88?" rather than being asked to trust the number. */
  score_breakdown: ScoreBreakdown;
  exploit_sources: string[];
  exploit_links: Record<string, string[]>;
  tags: string[];
  solution_status: string;
  custom_fields: Record<string, unknown>;
  host_count: number;
  first_seen_at: string;
  last_seen_at: string;
  has_conflicting_status: boolean;
  // True when at least one of this group's hosts was not matched by any inventory row.
  not_in_inventory: boolean;
  /**
   * Every DISTINCT inventory value the group's hosts carry, keyed by template field
   * (node_type and owner included, though the match promotes those to real host columns).
   *
   * `custom_fields` above holds only the FIRST contributing host's value. Deduplication is
   * on node type + software vendor + vulnerability name, so one unified row routinely spans
   * several hardware OEMs, owners or domains — render from this, not from custom_fields,
   * anywhere the value is presented as the row's own.
   */
  custom_field_values: Record<string, string[]>;
  /** Scanner products behind this group's findings, e.g. ["Tenable Nessus"]. */
  sources: string[];
  /** How many raw findings collapsed into this one unified row. host_count answers "how
   *  much estate is affected"; this answers "how much scanner noise deduplication removed". */
  finding_count: number;
  remediation: Remediation;
  remediation_generated_at: string | null;
}

export interface HostSummary {
  id: string;
  host_ip: string | null;
  host_fqdn: string | null;
  netbios_name: string | null;
  node_type: string | null;
  lob: string | null;
  owner: string | null;
}

export interface NotificationLog {
  id: string;
  recipient: string;
  subject: string;
  status: string;
  error_message: string | null;
  sent_at: string;
}

export interface UniqueVulnerabilityDetail extends UniqueVulnerability {
  hosts: HostSummary[];
  last_notification: NotificationLog | null;
}

export interface UniqueVulnerabilityListResponse {
  total: number;
  items: UniqueVulnerability[];
}

export interface UniqueVulnerabilityFilters {
  severity?: string;
  owner?: string;
  lob?: string;
  node_type?: string;
  priority_bucket?: string;
  solution_status?: string;
  tag?: string[];
  search?: string;
}

export interface UniqueVulnerabilityUpdate {
  solution_status?: string;
}

export const SOLUTION_STATUS_OPTIONS = [
  { value: "solution_available", label: "Solution available" },
  { value: "solution_not_available", label: "Solution not available" },
  { value: "resolved", label: "Resolved" },
] as const;

export interface VulnFieldDefinition {
  id: string;
  field_key: string;
  label: string;
  field_type: string;
  options: string[];
  is_required: boolean;
  is_system: boolean;
  /**
   * Where the value comes from:
   *  - "scan"      parsed from the scanner export; the name is fixed and cannot be renamed
   *  - "inventory" mapped from the uploaded inventory, remapped on every upload
   *  - "workflow"  set inside the platform (status, owner)
   *  - "legacy"    predates the canonical template; kept for data, pending admin review
   */
  source: "scan" | "inventory" | "workflow" | "legacy";
  sort_order: number;
}

export const FIELD_SOURCE_LABEL: Record<VulnFieldDefinition["source"], string> = {
  scan: "From scan",
  inventory: "From inventory",
  workflow: "Platform",
  legacy: "Legacy",
};

export interface VulnFieldDefinitionCreate {
  field_key: string;
  label: string;
  field_type: string;
  options?: string[];
  is_required?: boolean;
  sort_order?: number;
}

export interface VulnFieldDefinitionUpdate {
  label?: string;
  options?: string[];
  is_required?: boolean;
  sort_order?: number;
}

export interface SopRule {
  id: string;
  name: string;
  match_type: string;
  match_value: string;
  /**
   * The severity a matching finding is re-rated to. Named `priority_bucket` for the column
   * it has always been stored in; what it actually sets is normalized_severity at ingestion
   * (backend/app/ingestion/pipeline.py), which is why the UI calls it a severity.
   */
  priority_bucket: string;
  rationale: string | null;
  is_active: boolean;
  priority: number;
  created_at: string;
  updated_at: string;
  /** Findings this rule has already re-rated, across the uploads done so far. */
  matched_finding_count: number;
}

export type SopRuleCreate = Omit<
  SopRule,
  "id" | "created_at" | "updated_at" | "matched_finding_count"
>;
export type SopRuleUpdate = Partial<SopRuleCreate>;

export interface CountBucket {
  key: string;
  count: number;
}

export interface ConflictingGroupRow {
  group_id: string;
  dedup_key: string;
  vulnerability_name: string;
  lob: string;
  owner: string | null;
  solution_status: string;
}

export interface DashboardSummary {
  total_groups: number;
  total_raw_findings: number;
  by_severity: CountBucket[];
  by_priority_bucket: CountBucket[];
  by_owner: CountBucket[];
  by_lob: CountBucket[];
  by_node_type: CountBucket[];
  by_solution_status: CountBucket[];
  conflicting_status: ConflictingGroupRow[];
}

export interface DashboardActivity {
  new_groups: number;
  new_groups_by_severity: CountBucket[];
  remediated: number;
  new_lobs: number;
  new_hosts: number;
  new_scans: number;
  new_notifications: number;
  total_groups: number;
  total_raw_findings: number;
  total_hosts: number;
  total_lobs: number;
  total_by_severity: CountBucket[];
}

/** One field the home page can slice its metrics by - see /api/dashboard/dimensions. */
export interface DimensionOption {
  field_key: string;
  label: string;
  /** "column" = a first-class group column, "inventory" = a mapped template field,
   *  "custom" = a custom_fields key with no field definition behind it yet. */
  source: "column" | "inventory" | "custom";
}

export interface DimensionRow {
  key: string;
  total: number;
  open: number;
  remediated: number;
  open_critical: number;
  open_high: number;
  net_risk_score: number;
  /** Groups the model has actually scored — the deterministic score always covers 100%. */
  ai_scored: number;
  ranked: number;
}

export interface DimensionBreakdown {
  field_key: string;
  label: string;
  rows: DimensionRow[];
  /** Values the row limit folded off the end, so the UI can say what it is not showing. */
  truncated: number;
}

export interface DashboardMetrics {
  total_groups: number;
  total_open: number;
  total_remediated: number;
  total_hosts: number;
  total_lobs: number;
  hosts_with_open: number;
  open_critical: number;
  open_high: number;
  open_by_severity: CountBucket[];
  open_by_priority: CountBucket[];
  by_solution_status: CountBucket[];
  top_lob: DimensionRow | null;
  lob_rows: DimensionRow[];
}

export async function uploadScan(file: File, lobId: string): Promise<ScanImport> {
  const formData = new FormData();
  formData.append("file", file);
  formData.append("lob_id", lobId);
  const { data } = await apiClient.post<ScanImport>("/api/scans/upload", formData);
  return data;
}

export async function listScans(lobId?: string): Promise<ScanImport[]> {
  const { data } = await apiClient.get<ScanImport[]>("/api/scans", {
    params: lobId ? { lob_id: lobId } : {},
  });
  return data;
}

export async function deleteScan(scanId: string): Promise<void> {
  await apiClient.delete(`/api/scans/${scanId}`);
}

export async function listFindings(
  limit = 100,
  offset = 0,
  lob?: string
): Promise<FindingListResponse> {
  const { data } = await apiClient.get<FindingListResponse>("/api/findings", {
    params: { limit, offset, ...(lob ? { lob } : {}) },
  });
  return data;
}

export async function listUniqueVulnerabilities(
  filters: UniqueVulnerabilityFilters = {},
  limit = 100,
  offset = 0
): Promise<UniqueVulnerabilityListResponse> {
  const { data } = await apiClient.get<UniqueVulnerabilityListResponse>(
    "/api/vulnerabilities",
    { params: { ...filters, limit, offset } }
  );
  return data;
}

export async function getUniqueVulnerability(id: string): Promise<UniqueVulnerabilityDetail> {
  const { data } = await apiClient.get<UniqueVulnerabilityDetail>(
    `/api/vulnerabilities/${id}`
  );
  return data;
}

/** Generate and persist AI remediation for one group.
 *
 * Synchronous and slow — one LLM call, minutes on a local model — so callers must show a
 * pending state rather than assuming this returns promptly. */
export async function generateRemediation(id: string): Promise<UniqueVulnerabilityDetail> {
  const { data } = await apiClient.post<UniqueVulnerabilityDetail>(
    `/api/vulnerabilities/${id}/remediation`,
    undefined,
    { timeout: 900_000 }
  );
  return data;
}

export async function updateUniqueVulnerability(
  id: string,
  patch: UniqueVulnerabilityUpdate
): Promise<UniqueVulnerability> {
  const { data } = await apiClient.patch<UniqueVulnerability>(
    `/api/vulnerabilities/${id}`,
    patch
  );
  return data;
}

export interface ReprioritizeStatus {
  status: "idle" | "running" | "complete" | "cancelled" | "failed";
  total: number;
  done: number;
  started_at: string | null;
  finished_at: string | null;
  /** Why a `failed` run failed, as "ExceptionType: message". */
  error?: string | null;
  /** The LOB this run was scoped to, or null for the whole estate. */
  lob?: string | null;
}

export interface PriorityPreview {
  priority_bucket: string;
  priority_source: string;
  priority_rationale: string;
  exploit_sources: string[];
  exploit_links: Record<string, string[]>;
  tags: string[];
  epss_score: number | null;
  is_kev: boolean;
  ai_risk_score: number | null;
}

/** Starts a prioritization run. Pass a LOB name to scope it; omit for the whole estate.
 *  The run is BY dedup_key, which is shared across LOBs, so a scoped run also refreshes
 *  groups elsewhere that share those keys — see run_reprioritize_all. */
export async function reprioritizeAll(lob?: string): Promise<ReprioritizeStatus> {
  const { data } = await apiClient.post<ReprioritizeStatus>(
    "/api/vulnerabilities/reprioritize",
    null,
    { params: lob ? { lob } : {} }
  );
  return data;
}

export async function getReprioritizeStatus(): Promise<ReprioritizeStatus> {
  const { data } = await apiClient.get<ReprioritizeStatus>(
    "/api/vulnerabilities/reprioritize/status"
  );
  return data;
}

export async function stopPrioritization(): Promise<void> {
  await apiClient.post("/api/vulnerabilities/reprioritize/stop");
}

export async function previewPriority(groupId: string): Promise<PriorityPreview> {
  const { data } = await apiClient.post<PriorityPreview>(
    `/api/vulnerabilities/${groupId}/preview-priority`
  );
  return data;
}

/** One instrumented call in a scoring trace — see backend app/prioritization/trace.py.
 *  `params` is what the call was given, `result` a summary of what it returned; the AI step's
 *  result additionally carries `prompt`, `raw_response`, `options`, `model`, `base_url`. */
export interface TraceStep {
  name: string;
  category: "feed" | "ai" | "compute";
  params: Record<string, unknown>;
  result: Record<string, unknown>;
  elapsed_ms: number;
}

export interface PriorityTrace extends PriorityPreview {
  group_id: string;
  vulnerability_name: string;
  risk_score: number | null;
  score_breakdown: ScoreBreakdown | null;
  cwe_ids: string[];
  total_elapsed_ms: number;
  steps: TraceStep[];
}

/** Scores one vulnerability through the real pipeline (feeds → AI) WITHOUT persisting, and
 *  returns the full call trace. Synchronous and makes one live model call, so it can take
 *  1–2 minutes — hence the generous timeout (the global axios client sets none). */
export async function previewPriorityTrace(groupId: string): Promise<PriorityTrace> {
  const { data } = await apiClient.post<PriorityTrace>(
    `/api/vulnerabilities/${groupId}/preview-priority-trace`,
    null,
    { timeout: 300_000 }
  );
  return data;
}

export interface BatchScoreResult extends PriorityPreview {
  group_id: string;
  vulnerability_name: string;
  host_count: number;
  node_type: string;
  max_severity: string | null;
  criticality_weight: number | null;
  // Present only when reprioritizeBatch was called with rank=true.
  ai_rank: number | null;
  ai_rank_rationale: string | null;
  rank_source: "ai" | "heuristic" | null;
}

export async function reprioritizeBatch(
  groupIds: string[],
  rank = false
): Promise<BatchScoreResult[]> {
  const { data } = await apiClient.post<BatchScoreResult[]>(
    "/api/vulnerabilities/reprioritize-batch",
    { group_ids: groupIds, rank }
  );
  return data;
}

export interface RankTestStatus {
  status: "idle" | "running" | "complete" | "failed" | "cancelled";
  phase?: "scoring" | "ranking";
  total?: number;
  done?: number;
  started_at?: string;
  finished_at?: string;
  error?: string;
  rank_source?: "ai" | "heuristic";
  results?: BatchScoreResult[];
}

// Starts the Prioritization Test batch as a background job (scoring every selected group,
// then one AI ranking pass). Poll getRankTestStatus for progress and, finally, results.
export async function startRankTestRun(groupIds: string[]): Promise<void> {
  await apiClient.post("/api/vulnerabilities/rank-test-run", { group_ids: groupIds });
}

export async function getRankTestStatus(): Promise<RankTestStatus> {
  const { data } = await apiClient.get<RankTestStatus>(
    "/api/vulnerabilities/rank-test-run/status"
  );
  return data;
}

export interface PrioritizationTiers {
  sop: boolean;
  public_exploit: boolean;
  ai_reasoning: boolean;
}

export async function getPrioritizationTiers(): Promise<PrioritizationTiers> {
  const { data } = await apiClient.get<PrioritizationTiers>(
    "/api/settings/prioritization-tiers"
  );
  return data;
}

export async function updatePrioritizationTiers(
  tiers: PrioritizationTiers
): Promise<PrioritizationTiers> {
  const { data } = await apiClient.put<PrioritizationTiers>(
    "/api/settings/prioritization-tiers",
    tiers
  );
  return data;
}

/** Criticality rules keyed by inventory field value: {field_key: {value: weight}}, weights 1-10. */
export type CriticalityRules = Record<string, Record<string, number>>;

export interface NodeCriticalitySettings {
  rules: CriticalityRules;
  /** What an unmatched value scores (the Node criticality page's "5, average" default). */
  default_weight: number;
}

export interface CriticalityValue {
  value: string;
  host_count: number;
  /** Current weight for this value, or null when unset (scores default_weight). */
  weight: number | null;
}

export interface CriticalityField {
  field_key: string;
  label: string;
  values: CriticalityValue[];
}

export interface NodeCriticalityValues {
  fields: CriticalityField[];
}

export async function getNodeCriticality(): Promise<NodeCriticalitySettings> {
  const { data } = await apiClient.get<NodeCriticalitySettings>("/api/settings/node-criticality");
  return data;
}

export async function updateNodeCriticality(
  rules: CriticalityRules
): Promise<NodeCriticalitySettings> {
  const { data } = await apiClient.put<NodeCriticalitySettings>("/api/settings/node-criticality", {
    rules,
  });
  return data;
}

export async function getNodeCriticalityValues(): Promise<NodeCriticalityValues> {
  const { data } = await apiClient.get<NodeCriticalityValues>(
    "/api/settings/node-criticality/values"
  );
  return data;
}

export async function getDashboardSummary(lob?: string): Promise<DashboardSummary> {
  const { data } = await apiClient.get<DashboardSummary>("/api/dashboard/summary", {
    params: lob ? { lob } : {},
  });
  return data;
}

export async function getDashboardActivity(days = 7): Promise<DashboardActivity> {
  const { data } = await apiClient.get<DashboardActivity>("/api/dashboard/activity", {
    params: { days },
  });
  return data;
}

export interface SourceCount {
  source: string;
  count: number;
}

export interface AiBackfillStatus {
  status: "idle" | "running" | "complete" | "cancelled" | "failed";
  total: number;
  /** Attempts, not successes — the ai_scored/fell_back pair is the real outcome. */
  done: number;
  ai_scored: number;
  fell_back: number;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  note: string | null;
  rank_source: string | null;
}

export interface PrioritizationCoverage {
  total_groups: number;
  scored: number;
  unscored: number;
  ai_scored: number;
  ai_pending: number;
  ranked: number;
  /** Model calls a backfill would make — one per dedup_key, not per group. */
  pending_dedup_keys: number;
  by_source: SourceCount[];
  blocked_reason: string | null;
  backfill: AiBackfillStatus;
}

export async function getPrioritizationCoverage(
  lob?: string
): Promise<PrioritizationCoverage> {
  const { data } = await apiClient.get<PrioritizationCoverage>(
    "/api/prioritization/coverage",
    { params: lob ? { lob } : {} }
  );
  return data;
}

export async function startAiBackfill(): Promise<AiBackfillStatus> {
  const { data } = await apiClient.post<AiBackfillStatus>("/api/prioritization/backfill-ai");
  return data;
}

/** One line in the notification centre — see backend/app/api/routes/system.py. */
export interface SystemNotification {
  id: string;
  level: "error" | "warning" | "success" | "info";
  title: string;
  detail: string | null;
  source: "ranking" | "model" | "feeds" | "email";
  at: string | null;
  action_path: string | null;
  action_label: string | null;
  /** 0..1 for an in-flight job; null for everything else. */
  progress: number | null;
  progress_label: string | null;
}

export interface SystemNotifications {
  items: SystemNotification[];
  error_count: number;
  warning_count: number;
  running: boolean;
}

export interface AttackSurfaceVuln {
  id: string;
  vulnerability_name: string;
  max_severity: string;
  priority_bucket: string | null;
  is_kev: boolean;
  risk_score: number | null;
  cve_list: string[];
}

export interface AttackSurfaceService {
  /** Null for the host-local bucket (is_local true). */
  port: number | null;
  protocol: string | null;
  service: string;
  is_local: boolean;
  vulnerabilities: AttackSurfaceVuln[];
}

export interface AttackSurface {
  host_id: string;
  host_name: string;
  lob: string | null;
  node_type: string | null;
  owner: string | null;
  criticality: string | null;
  services: AttackSurfaceService[];
}

export async function getAttackSurface(hostId: string): Promise<AttackSurface> {
  const { data } = await apiClient.get<AttackSurface>(`/api/hosts/${hostId}/attack-surface`);
  return data;
}

export async function getSystemNotifications(): Promise<SystemNotifications> {
  const { data } = await apiClient.get<SystemNotifications>("/api/system/notifications");
  return data;
}

export async function getDashboardMetrics(lob?: string): Promise<DashboardMetrics> {
  const { data } = await apiClient.get<DashboardMetrics>("/api/dashboard/metrics", {
    params: lob ? { lob } : {},
  });
  return data;
}

export async function listDashboardDimensions(): Promise<DimensionOption[]> {
  const { data } = await apiClient.get<DimensionOption[]>("/api/dashboard/dimensions");
  return data;
}

export async function getDashboardDimension(
  fieldKey: string,
  lob?: string,
  limit = 12
): Promise<DimensionBreakdown> {
  const { data } = await apiClient.get<DimensionBreakdown>("/api/dashboard/dimension", {
    params: { field_key: fieldKey, limit, ...(lob ? { lob } : {}) },
  });
  return data;
}

// ---------------------------------------------------------------------------
// Assets (hosts, reverse of vulnerabilities: one host -> many vulnerabilities)
// ---------------------------------------------------------------------------

export interface AssetSummary {
  id: string;
  host_ip: string | null;
  host_fqdn: string | null;
  netbios_name: string | null;
  node_type: string | null;
  owner: string | null;
  lob: string | null;
  /** Analyst-assigned per-asset criticality: critical|high|medium|low|info. */
  criticality: string | null;
  /**
   * Every inventory template field except node_type/owner, which the inventory match
   * promotes to real host columns. Keyed by the template's field_key.
   */
  custom_fields: Record<string, unknown>;
  severity_counts: CountBucket[];
}

export interface AssetListResponse {
  total: number;
  items: AssetSummary[];
}

export interface AssetDetail extends AssetSummary {
  vulnerability_groups: UniqueVulnerability[];
}

export interface AssetFilters {
  lob?: string;
  node_type?: string;
  owner?: string;
  criticality?: string;
  search?: string;
}

export async function listHosts(
  filters: AssetFilters,
  limit = 100,
  offset = 0
): Promise<AssetListResponse> {
  const { data } = await apiClient.get<AssetListResponse>("/api/hosts", {
    params: { ...filters, limit, offset },
  });
  return data;
}

export async function getHost(id: string): Promise<AssetDetail> {
  const { data } = await apiClient.get<AssetDetail>(`/api/hosts/${id}`);
  return data;
}

export const ASSET_CRITICALITY_LEVELS = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
] as const;

/** PATCHes the per-asset criticality on the inventory hosts table. */
export async function updateHostCriticality(
  id: string,
  criticality: string | null
): Promise<AssetSummary> {
  const { data } = await apiClient.patch<AssetSummary>(`/api/hosts/${id}`, {
    criticality,
  });
  return data;
}

export interface BreakdownRow {
  key: string;
  total: number;
  statuses: CountBucket[];
}

export interface DashboardBreakdown {
  lob: string | null;
  group_by: string;
  status_dimension: string;
  rows: BreakdownRow[];
}

export async function getDashboardBreakdown(params: {
  group_by: string;
  lob?: string;
  status_dimension?: string;
}): Promise<DashboardBreakdown> {
  const { data } = await apiClient.get<DashboardBreakdown>("/api/dashboard/breakdown", {
    params,
  });
  return data;
}

// ---------------------------------------------------------------------------
// Contacts + Email templates
// ---------------------------------------------------------------------------

export interface ScopeFilters {
  [fieldKey: string]: string[];
}

export interface Contact {
  id: string;
  name: string;
  email: string;
  role: string | null;
  contact_type_id: string | null;
  contact_type_name: string | null;
  lob_id: string | null;
  lob_name: string | null;
  scope_mode: string;
  scope_lob_id: string | null;
  scope_filters: ScopeFilters;
  created_at: string;
}

export interface ContactCreate {
  name: string;
  email: string;
  role?: string | null;
  contact_type_id?: string | null;
  lob_id?: string | null;
  scope_mode?: string;
  scope_lob_id?: string | null;
  scope_filters?: ScopeFilters;
}

export type ContactUpdate = Partial<ContactCreate>;

export interface EmailTemplate {
  id: string;
  name: string;
  subject: string;
  body: string;
  lob_id: string | null;
  lob_name: string | null;
  scope_mode: string;
  scope_lob_id: string | null;
  scope_filters: ScopeFilters;
  to_contact_ids: string[];
  cc_contact_ids: string[];
  created_at: string;
  updated_at: string;
}

export interface EmailTemplateCreate {
  name: string;
  subject: string;
  body: string;
  scope_mode?: string;
  scope_lob_id?: string | null;
  scope_filters?: ScopeFilters;
  to_contact_ids?: string[];
  cc_contact_ids?: string[];
}

export type EmailTemplateUpdate = Partial<EmailTemplateCreate>;

export interface ScopeField {
  field_key: string;
  label: string;
  source: "group" | "inventory" | "scan";
  values: string[];
}

export interface DigestGroupRow {
  vulnerability_name: string;
  max_severity: string;
  host_count: number;
  lob: string;
  owner: string | null;
}

export interface DigestRecipient {
  id: string;
  name: string;
  email: string;
  role: string | null;
  lob_name: string | null;
  group_count: number;
}

export interface EmailTemplatePreview {
  group_count: number;
  total_count: number;
  severity_breakdown: CountBucket[];
  sample_groups: DigestGroupRow[];
  rendered_subject: string;
  rendered_html: string;
  to_recipients: DigestRecipient[];
  cc_recipients: DigestRecipient[];
}

export interface ScopeCountRequest {
  scope_mode: string;
  scope_lob_id: string | null;
  scope_filters: ScopeFilters;
}

export interface ScopeCountResult {
  matched_count: number;
  total_count: number;
  severity_breakdown: CountBucket[];
}

export interface SendFailure {
  recipient: string;
  error: string;
}

export interface SendResult {
  sent: number;
  failed: SendFailure[];
}

export async function listContacts(lobId?: string): Promise<Contact[]> {
  const { data } = await apiClient.get<Contact[]>("/api/contacts", {
    params: lobId ? { lob_id: lobId } : {},
  });
  return data;
}

export async function createContact(payload: ContactCreate): Promise<Contact> {
  const { data } = await apiClient.post<Contact>("/api/contacts", payload);
  return data;
}

export async function updateContact(
  id: string,
  payload: ContactUpdate
): Promise<Contact> {
  const { data } = await apiClient.patch<Contact>(`/api/contacts/${id}`, payload);
  return data;
}

export async function deleteContact(id: string): Promise<void> {
  await apiClient.delete(`/api/contacts/${id}`);
}

export interface ContactType {
  id: string;
  key: string;
  label: string;
  scope: string;
  is_builtin: boolean;
  created_at: string;
  in_use: number;
}

export interface ContactTypeCreate {
  key: string;
  label: string;
  scope: string;
}

export type ContactTypeUpdate = Partial<Pick<ContactType, "label" | "scope">>;

export async function listContactTypes(): Promise<ContactType[]> {
  const { data } = await apiClient.get<ContactType[]>("/api/contact-types");
  return data;
}

export async function createContactType(payload: ContactTypeCreate): Promise<ContactType> {
  const { data } = await apiClient.post<ContactType>("/api/contact-types", payload);
  return data;
}

export async function updateContactType(
  id: string,
  payload: ContactTypeUpdate
): Promise<ContactType> {
  const { data } = await apiClient.patch<ContactType>(`/api/contact-types/${id}`, payload);
  return data;
}

export async function deleteContactType(id: string): Promise<void> {
  await apiClient.delete(`/api/contact-types/${id}`);
}

export async function listEmailTemplates(lobId?: string): Promise<EmailTemplate[]> {
  const { data } = await apiClient.get<EmailTemplate[]>("/api/email-templates", {
    params: lobId ? { lob_id: lobId } : {},
  });
  return data;
}

export async function createEmailTemplate(
  payload: EmailTemplateCreate
): Promise<EmailTemplate> {
  const { data } = await apiClient.post<EmailTemplate>("/api/email-templates", payload);
  return data;
}

export async function updateEmailTemplate(
  id: string,
  payload: EmailTemplateUpdate
): Promise<EmailTemplate> {
  const { data } = await apiClient.patch<EmailTemplate>(
    `/api/email-templates/${id}`,
    payload
  );
  return data;
}

export async function deleteEmailTemplate(id: string): Promise<void> {
  await apiClient.delete(`/api/email-templates/${id}`);
}

export async function listScopeFields(): Promise<ScopeField[]> {
  const { data } = await apiClient.get<ScopeField[]>("/api/email-templates/fields");
  return data;
}

export async function scopeCount(payload: ScopeCountRequest): Promise<ScopeCountResult> {
  const { data } = await apiClient.post<ScopeCountResult>(
    "/api/email-templates/scope-count",
    payload
  );
  return data;
}

export async function previewEmailTemplate(id: string): Promise<EmailTemplatePreview> {
  const { data } = await apiClient.post<EmailTemplatePreview>(
    `/api/email-templates/${id}/preview`
  );
  return data;
}

export async function sendEmailTemplate(id: string): Promise<SendResult> {
  const { data } = await apiClient.post<SendResult>(`/api/email-templates/${id}/send`);
  return data;
}

// ---------------------------------------------------------------------------
// Lines of Business
// ---------------------------------------------------------------------------

export interface LineOfBusiness {
  id: string;
  name: string;
  description: string | null;
  is_active: boolean;
  sort_order: number;
  created_at: string;
}

export interface LineOfBusinessCreate {
  name: string;
  description?: string | null;
  sort_order?: number;
}

export interface LineOfBusinessUpdate {
  name?: string;
  description?: string | null;
  is_active?: boolean;
  sort_order?: number;
}

export async function listLobs(includeInactive = false): Promise<LineOfBusiness[]> {
  const { data } = await apiClient.get<LineOfBusiness[]>("/api/lobs", {
    params: { include_inactive: includeInactive },
  });
  return data;
}

export async function getLob(id: string): Promise<LineOfBusiness> {
  const { data } = await apiClient.get<LineOfBusiness>(`/api/lobs/${id}`);
  return data;
}

export async function createLob(payload: LineOfBusinessCreate): Promise<LineOfBusiness> {
  const { data } = await apiClient.post<LineOfBusiness>("/api/lobs", payload);
  return data;
}

export async function deleteLob(id: string): Promise<void> {
  await apiClient.delete(`/api/lobs/${id}`);
}

export async function updateLob(
  id: string,
  patch: LineOfBusinessUpdate
): Promise<LineOfBusiness> {
  const { data } = await apiClient.patch<LineOfBusiness>(`/api/lobs/${id}`, patch);
  return data;
}

// ---------------------------------------------------------------------------
// Inventory
// ---------------------------------------------------------------------------

export interface InventoryImport {
  id: string;
  lob_id: string;
  filename: string;
  file_format: string;
  status: string;
  detected_columns: string[];
  /** The applied ColumnMapping, or {} before the mapping step has been run. Note the
   *  field_map inside it is keyed by TEMPLATE FIELD, valued by inventory column. */
  column_mapping: Partial<ColumnMapping>;
  row_count: number;
  matched_count: number;
  unmatched_count: number;
  error_message: string | null;
  uploaded_at: string;
}

export interface InventoryUpload extends InventoryImport {
  sample_rows: Record<string, string>[];
}

export interface ColumnMapping {
  host_id_column: string;
  host_id_field: "fqdn" | "ip" | "netbios";
  field_map: Record<string, string>;
}

export interface InventoryRecord {
  id: string;
  host_identifier: string | null;
  matched_host_asset_id: string | null;
  row: Record<string, string>;
  mapped_fields: Record<string, string>;
  severity_counts: CountBucket[];
}

export async function uploadInventory(
  lobId: string,
  file: File
): Promise<InventoryUpload> {
  const formData = new FormData();
  formData.append("file", file);
  const { data } = await apiClient.post<InventoryUpload>(
    `/api/lobs/${lobId}/inventory/upload`,
    formData
  );
  return data;
}

export async function listInventory(lobId: string): Promise<InventoryImport[]> {
  const { data } = await apiClient.get<InventoryImport[]>(`/api/lobs/${lobId}/inventory`);
  return data;
}

export async function deleteInventory(inventoryId: string): Promise<void> {
  await apiClient.delete(`/api/inventory/${inventoryId}`);
}

export async function applyInventoryMapping(
  inventoryId: string,
  mapping: ColumnMapping
): Promise<InventoryImport> {
  const { data } = await apiClient.post<InventoryImport>(
    `/api/inventory/${inventoryId}/apply-mapping`,
    mapping
  );
  return data;
}

/** Returns the import plus a sample of its rows, so the mapping form can be reopened for
 *  any import — not only the one just uploaded. */
export async function getInventory(inventoryId: string): Promise<InventoryUpload> {
  const { data } = await apiClient.get<InventoryUpload>(`/api/inventory/${inventoryId}`);
  return data;
}

export async function listInventoryRecords(
  inventoryId: string,
  matched?: boolean
): Promise<InventoryRecord[]> {
  const { data } = await apiClient.get<InventoryRecord[]>(
    `/api/inventory/${inventoryId}/records`,
    { params: matched === undefined ? {} : { matched } }
  );
  return data;
}

// Hosts that appeared in this LOB's scans but were NOT matched by any inventory row -
// the reverse view of InventoryRecord.matched_host_asset_id.
export interface UnmatchedScanHost {
  id: string;
  host_ip: string | null;
  host_fqdn: string | null;
  netbios_name: string | null;
  severity_counts: CountBucket[];
}

export async function listUnmatchedScanHosts(lobId: string): Promise<UnmatchedScanHost[]> {
  const { data } = await apiClient.get<UnmatchedScanHost[]>(
    `/api/lobs/${lobId}/inventory/unmatched-scan-hosts`
  );
  return data;
}

// ---------------------------------------------------------------------------
// AI settings (Ollama)
// ---------------------------------------------------------------------------

export interface AiSettings {
  ai_provider: string;
  ai_model: string;
  ollama_base_url: string;
  last_error: string | null;
  last_error_at: string | null;
}

export interface AiTestResult {
  ok: boolean;
  detail: string;
  model_count: number;
}

export async function getAiSettings(): Promise<AiSettings> {
  const { data } = await apiClient.get<AiSettings>("/api/ai/settings");
  return data;
}

export async function updateAiSettings(patch: Partial<AiSettings>): Promise<AiSettings> {
  const { data } = await apiClient.put<AiSettings>("/api/ai/settings", patch);
  return data;
}

export async function listAiModels(): Promise<string[]> {
  const { data } = await apiClient.get<{ models: string[] }>("/api/ai/models");
  return data.models;
}

export async function testAiConnection(): Promise<AiTestResult> {
  const { data } = await apiClient.post<AiTestResult>("/api/ai/test");
  return data;
}

// ---------------------------------------------------------------------------
// Grouping settings (dedup fields)
// ---------------------------------------------------------------------------

export async function getDedupFields(): Promise<string[]> {
  const { data } = await apiClient.get<{ dedup_fields: string[] }>(
    "/api/settings/dedup-fields"
  );
  return data.dedup_fields;
}

export async function updateDedupFields(fields: string[]): Promise<string[]> {
  const { data } = await apiClient.put<{ dedup_fields: string[] }>(
    "/api/settings/dedup-fields",
    { dedup_fields: fields }
  );
  return data.dedup_fields;
}

export async function rebuildGroups(): Promise<{ touched_dedup_keys: number }> {
  const { data } = await apiClient.post<{ touched_dedup_keys: number }>(
    "/api/settings/dedup-fields/rebuild"
  );
  return data;
}

export async function listTemplateFields(): Promise<VulnFieldDefinition[]> {
  const { data } = await apiClient.get<VulnFieldDefinition[]>("/api/templates/fields");
  return data;
}

export async function createTemplateField(
  payload: VulnFieldDefinitionCreate
): Promise<VulnFieldDefinition> {
  const { data } = await apiClient.post<VulnFieldDefinition>("/api/templates/fields", payload);
  return data;
}

export async function updateTemplateField(
  id: string,
  patch: VulnFieldDefinitionUpdate
): Promise<VulnFieldDefinition> {
  const { data } = await apiClient.patch<VulnFieldDefinition>(
    `/api/templates/fields/${id}`,
    patch
  );
  return data;
}

export async function deleteTemplateField(id: string): Promise<void> {
  await apiClient.delete(`/api/templates/fields/${id}`);
}

export async function listSopRules(): Promise<SopRule[]> {
  const { data } = await apiClient.get<SopRule[]>("/api/sop-rules");
  return data;
}

export async function createSopRule(payload: SopRuleCreate): Promise<SopRule> {
  const { data } = await apiClient.post<SopRule>("/api/sop-rules", payload);
  return data;
}

export async function updateSopRule(id: string, patch: SopRuleUpdate): Promise<SopRule> {
  const { data } = await apiClient.patch<SopRule>(`/api/sop-rules/${id}`, patch);
  return data;
}

export async function deleteSopRule(id: string): Promise<void> {
  await apiClient.delete(`/api/sop-rules/${id}`);
}

// --- Risk scoring weights -------------------------------------------------
// Mirrors backend/app/schemas/scoring_weights.py. Labels, help text and defaults come from
// the server so the page never hardcodes numbers that live in scoring.py.

export interface SignalMeta {
  key: string;
  label: string;
  help: string;
}

export interface EvidenceTierMeta {
  key: string;
  label: string;
}

export interface ScoringOptions {
  host_count_cap: number;
  use_epss_percentile: boolean;
  redistribute_when_no_evidence: boolean;
  sop_mode: "adjust" | "override";
  sop_max_bucket_shift: number;
  /** Which signals take part in the score; a disabled signal contributes 0 regardless of
   *  its weight (the on/off switches on the Scoring page). */
  enabled_signals: string[];
  /** Risk score at or above which a vulnerability is "prioritized" on the LOB page. */
  prioritize_threshold: number;
}

export interface ScoringConfig {
  weights: Record<string, number>;
  no_evidence_weights: Record<string, number>;
  evidence_tiers: Record<string, number>;
  thresholds: Record<string, number>;
  options: ScoringOptions;
  signals: SignalMeta[];
  evidence_tier_meta: EvidenceTierMeta[];
  default_weights: Record<string, number>;
  default_no_evidence_weights: Record<string, number>;
  default_evidence_tiers: Record<string, number>;
  default_thresholds: Record<string, number>;
}

export interface ScoringConfigUpdate {
  weights?: Record<string, number>;
  no_evidence_weights?: Record<string, number>;
  evidence_tiers?: Record<string, number>;
  thresholds?: Record<string, number>;
  options?: Partial<ScoringOptions>;
}

export interface ScoreContribution {
  key: string;
  label: string;
  weight: number;
  normalized: number;
  points: number;
  detail: string;
}

export interface ScorePreviewRequest {
  epss_score?: number | null;
  epss_percentile?: number | null;
  cvss_v3?: number | null;
  node_criticality?: number | null;
  host_count?: number;
  ai_risk_score?: number | null;
  evidence?: string[];
  weights?: Record<string, number>;
  no_evidence_weights?: Record<string, number>;
  /** Unsaved per-signal on/off state, so the preview reflects a toggle before it is saved. */
  enabled_signals?: string[];
}

export interface ScorePreview {
  score: number;
  bucket: string;
  evidence_tier: string | null;
  evidence_strength: number;
  weights_used: Record<string, number>;
  contributions: ScoreContribution[];
}

export async function getScoringConfig(): Promise<ScoringConfig> {
  const { data } = await apiClient.get<ScoringConfig>("/api/scoring/config");
  return data;
}

export async function updateScoringConfig(
  patch: ScoringConfigUpdate
): Promise<ScoringConfig> {
  const { data } = await apiClient.put<ScoringConfig>("/api/scoring/config", patch);
  return data;
}

export async function previewScore(
  payload: ScorePreviewRequest
): Promise<ScorePreview> {
  const { data } = await apiClient.post<ScorePreview>("/api/scoring/preview", payload);
  return data;
}

// --- Exploitability / threat-intel settings -------------------------------
// Mirrors backend/app/schemas/exploit_settings.py. API keys are write-only: the server
// only ever sends back {configured, hint, source}, never the key, so the UI must treat a
// blank key field as "leave unchanged" and clear via the explicit clear_* flags.

export interface ApiKeyStatus {
  configured: boolean;
  hint: string | null;
  source: "db" | "env" | "none";
}

export interface ExploitIntelSettings {
  vulncheck_key: ApiKeyStatus;
  greynoise_key: ApiKeyStatus;
  exploitdb_csv_url: string;
  metasploit_modules_url: string;
  nuclei_templates_url: string;
  github_poc_url: string;
  vulncheck_kev_url: string;
  greynoise_api_base: string;
  kev_feed_url: string;
  epss_api_base: string;
  nvd_api_base: string;
  circl_api_base: string;
  epss_cache_ttl_hours: number;
  kev_cache_ttl_hours: number;
  exploit_ref_cache_ttl_hours: number;
  greynoise_cache_ttl_hours: number;
  github_poc_cache_ttl_hours: number;
  circl_cache_ttl_hours: number;
}

export interface ExploitIntelSettingsUpdate {
  vulncheck_api_key?: string;
  greynoise_api_key?: string;
  clear_vulncheck_api_key?: boolean;
  clear_greynoise_api_key?: boolean;
  exploitdb_csv_url?: string;
  metasploit_modules_url?: string;
  nuclei_templates_url?: string;
  github_poc_url?: string;
  vulncheck_kev_url?: string;
  greynoise_api_base?: string;
  kev_feed_url?: string;
  epss_api_base?: string;
  nvd_api_base?: string;
  circl_api_base?: string;
  epss_cache_ttl_hours?: number;
  kev_cache_ttl_hours?: number;
  exploit_ref_cache_ttl_hours?: number;
  greynoise_cache_ttl_hours?: number;
  github_poc_cache_ttl_hours?: number;
  circl_cache_ttl_hours?: number;
}

export type IntelSourceId =
  | "cisa_kev"
  | "vulncheck_kev"
  | "exploitdb"
  | "metasploit"
  | "nuclei"
  | "github_poc"
  | "nvd_poc"
  | "nvd"
  | "circl"
  | "greynoise"
  | "epss";

export interface IntelSourceStatus {
  id: IntelSourceId;
  label: string;
  description: string;
  url: string | null;
  requires_key: boolean;
  key_configured: boolean;
  key_source: string | null;
  enabled: boolean;
  cached_entries: number | null;
  last_refreshed_at: string | null;
  unique_cves_searched: number;
  hits: number;
  misses: number;
}

export interface ExploitTestResult {
  ok: boolean;
  detail: string;
  count: number;
}

export async function getExploitIntelSettings(): Promise<ExploitIntelSettings> {
  const { data } = await apiClient.get<ExploitIntelSettings>(
    "/api/exploit-intel/settings"
  );
  return data;
}

export async function updateExploitIntelSettings(
  patch: ExploitIntelSettingsUpdate
): Promise<ExploitIntelSettings> {
  const { data } = await apiClient.put<ExploitIntelSettings>(
    "/api/exploit-intel/settings",
    patch
  );
  return data;
}

export async function listIntelSources(): Promise<IntelSourceStatus[]> {
  const { data } = await apiClient.get<{ sources: IntelSourceStatus[] }>(
    "/api/exploit-intel/sources"
  );
  return data.sources;
}

export async function testIntelSource(
  sourceId: IntelSourceId
): Promise<ExploitTestResult> {
  const { data } = await apiClient.post<ExploitTestResult>(
    `/api/exploit-intel/test/${sourceId}`
  );
  return data;
}
