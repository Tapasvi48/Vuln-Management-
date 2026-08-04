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

export interface VulnerabilityGroup {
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
  epss_score: number | null;
  is_kev: boolean;
  priority_bucket: string | null;
  priority_source: string;
  priority_rationale: string | null;
  exploit_sources: string[];
  exploit_links: Record<string, string[]>;
  tags: string[];
  status: string;
  solution_status: string;
  custom_fields: Record<string, unknown>;
  host_count: number;
  first_seen_at: string;
  last_seen_at: string;
  has_conflicting_status: boolean;
  // True when at least one of this group's hosts was not matched by any inventory row.
  not_in_inventory: boolean;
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

export interface VulnerabilityGroupDetail extends VulnerabilityGroup {
  hosts: HostSummary[];
  last_notification: NotificationLog | null;
}

export interface VulnerabilityGroupListResponse {
  total: number;
  items: VulnerabilityGroup[];
}

export interface VulnerabilityGroupFilters {
  severity?: string;
  owner?: string;
  lob?: string;
  node_type?: string;
  priority_bucket?: string;
  status?: string;
  solution_status?: string;
  tag?: string[];
  search?: string;
}

export interface VulnerabilityGroupUpdate {
  status?: string;
  solution_status?: string;
}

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
  priority_bucket: string;
  rationale: string | null;
  is_active: boolean;
  priority: number;
  created_at: string;
  updated_at: string;
}

export type SopRuleCreate = Omit<SopRule, "id" | "created_at" | "updated_at">;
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

export async function listVulnerabilityGroups(
  filters: VulnerabilityGroupFilters = {},
  limit = 100,
  offset = 0
): Promise<VulnerabilityGroupListResponse> {
  const { data } = await apiClient.get<VulnerabilityGroupListResponse>(
    "/api/vulnerability-groups",
    { params: { ...filters, limit, offset } }
  );
  return data;
}

export async function getVulnerabilityGroup(id: string): Promise<VulnerabilityGroupDetail> {
  const { data } = await apiClient.get<VulnerabilityGroupDetail>(
    `/api/vulnerability-groups/${id}`
  );
  return data;
}

export async function updateVulnerabilityGroup(
  id: string,
  patch: VulnerabilityGroupUpdate
): Promise<VulnerabilityGroup> {
  const { data } = await apiClient.patch<VulnerabilityGroup>(
    `/api/vulnerability-groups/${id}`,
    patch
  );
  return data;
}

export async function notifyOwner(id: string): Promise<NotificationLog> {
  const { data } = await apiClient.post<NotificationLog>(
    `/api/vulnerability-groups/${id}/notify`
  );
  return data;
}

export interface ReprioritizeStatus {
  status: "idle" | "running" | "complete" | "cancelled" | "failed";
  total: number;
  done: number;
  started_at: string | null;
  finished_at: string | null;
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

export async function reprioritizeAll(): Promise<ReprioritizeStatus> {
  const { data } = await apiClient.post<ReprioritizeStatus>(
    "/api/vulnerability-groups/reprioritize"
  );
  return data;
}

export async function getReprioritizeStatus(): Promise<ReprioritizeStatus> {
  const { data } = await apiClient.get<ReprioritizeStatus>(
    "/api/vulnerability-groups/reprioritize/status"
  );
  return data;
}

export async function stopPrioritization(): Promise<void> {
  await apiClient.post("/api/vulnerability-groups/reprioritize/stop");
}

export async function previewPriority(groupId: string): Promise<PriorityPreview> {
  const { data } = await apiClient.post<PriorityPreview>(
    `/api/vulnerability-groups/${groupId}/preview-priority`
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
    "/api/vulnerability-groups/reprioritize-batch",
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
  await apiClient.post("/api/vulnerability-groups/rank-test-run", { group_ids: groupIds });
}

export async function getRankTestStatus(): Promise<RankTestStatus> {
  const { data } = await apiClient.get<RankTestStatus>(
    "/api/vulnerability-groups/rank-test-run/status"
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

export async function getNodeTypeCriticality(): Promise<Record<string, number>> {
  const { data } = await apiClient.get<{ weights: Record<string, number> }>(
    "/api/settings/node-type-criticality"
  );
  return data.weights;
}

export async function updateNodeTypeCriticality(
  weights: Record<string, number>
): Promise<Record<string, number>> {
  const { data } = await apiClient.put<{ weights: Record<string, number> }>(
    "/api/settings/node-type-criticality",
    { weights }
  );
  return data.weights;
}

export async function getDashboardSummary(lob?: string): Promise<DashboardSummary> {
  const { data } = await apiClient.get<DashboardSummary>("/api/dashboard/summary", {
    params: lob ? { lob } : {},
  });
  return data;
}

// ---------------------------------------------------------------------------
// Assets (hosts, reverse of vulnerability-groups: one host -> many vulnerabilities)
// ---------------------------------------------------------------------------

export interface AssetSummary {
  id: string;
  host_ip: string | null;
  host_fqdn: string | null;
  netbios_name: string | null;
  node_type: string | null;
  owner: string | null;
  lob: string | null;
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
  vulnerability_groups: VulnerabilityGroup[];
}

export interface AssetFilters {
  lob?: string;
  node_type?: string;
  owner?: string;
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
  column_mapping: Record<string, unknown>;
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

export async function getInventory(inventoryId: string): Promise<InventoryImport> {
  const { data } = await apiClient.get<InventoryImport>(`/api/inventory/${inventoryId}`);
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
  vulncheck_kev_url: string;
  greynoise_api_base: string;
  kev_feed_url: string;
  epss_api_base: string;
  epss_cache_ttl_hours: number;
  kev_cache_ttl_hours: number;
  exploit_ref_cache_ttl_hours: number;
  greynoise_cache_ttl_hours: number;
}

export interface ExploitIntelSettingsUpdate {
  vulncheck_api_key?: string;
  greynoise_api_key?: string;
  clear_vulncheck_api_key?: boolean;
  clear_greynoise_api_key?: boolean;
  exploitdb_csv_url?: string;
  metasploit_modules_url?: string;
  vulncheck_kev_url?: string;
  greynoise_api_base?: string;
  kev_feed_url?: string;
  epss_api_base?: string;
  epss_cache_ttl_hours?: number;
  kev_cache_ttl_hours?: number;
  exploit_ref_cache_ttl_hours?: number;
  greynoise_cache_ttl_hours?: number;
}

export type IntelSourceId =
  | "cisa_kev"
  | "vulncheck_kev"
  | "exploitdb"
  | "metasploit"
  | "greynoise"
  | "epss";

export interface IntelSourceStatus {
  id: IntelSourceId;
  label: string;
  description: string;
  requires_key: boolean;
  key_configured: boolean;
  key_source: string | null;
  enabled: boolean;
  cached_entries: number | null;
  last_refreshed_at: string | null;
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
