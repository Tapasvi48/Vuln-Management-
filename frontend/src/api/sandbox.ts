import { apiClient } from "./client";

/** One ad-hoc CSV upload batch (backend SandboxBatchOut). */
export interface SandboxBatch {
  id: string;
  name: string;
  status: string;
  total: number;
  done_count: number;
  error_message: string | null;
  created_at: string;
  finished_at: string | null;
}

/** One assessed sandbox row (backend SandboxVulnOut). */
export interface SandboxVuln {
  id: string;
  batch_id: string;
  ip_address: string | null;
  host_name: string | null;
  node_type: string;
  vulnerability_name: string;
  reporter_severity: string | null;
  reporter_risk: string | null;
  closure_action_plan: string | null;
  timeline: string | null;
  cve_list: string[];
  resolution_source: string | null;
  max_cvss_v3: number | null;
  cwe_ids: string[];
  epss_score: number | null;
  is_kev: boolean;
  exploit_sources: string[];
  exploit_links: Record<string, string[]>;
  in_vulncheck_kev: boolean;
  active_exploitation: boolean;
  risk_score: number | null;
  score_breakdown: Record<string, unknown>;
  priority_bucket: string | null;
  ai_exploitation_assessment: string | null;
  ai_exploitability_score: number | null;
  ai_risk_score: number | null;
  ai_rationale: string | null;
  ai_only: boolean;
  assess_error: string | null;
}

/** Lightweight progress for a batch (backend BatchStatusOut). */
export interface BatchStatus {
  status: string;
  total: number;
  done_count: number;
  error_message: string | null;
}

export async function uploadSandboxCsv(file: File): Promise<SandboxBatch> {
  const form = new FormData();
  form.append("file", file);
  const { data } = await apiClient.post<SandboxBatch>("/api/sandbox/upload", form);
  return data;
}

/** Phase two: trigger AI ranking once feed enrichment is done (batch status "ready"). */
export async function prioritizeBatch(id: string): Promise<void> {
  await apiClient.post(`/api/sandbox/${id}/prioritize`);
}

export async function getBatchStatus(id: string): Promise<BatchStatus> {
  const { data } = await apiClient.get<BatchStatus>(`/api/sandbox/${id}/status`);
  return data;
}

export async function getBatchResults(id: string): Promise<SandboxVuln[]> {
  const { data } = await apiClient.get<SandboxVuln[]>(`/api/sandbox/${id}/results`);
  return data;
}

export async function listBatches(): Promise<SandboxBatch[]> {
  const { data } = await apiClient.get<SandboxBatch[]>("/api/sandbox/batches");
  return data;
}

export async function deleteBatch(id: string): Promise<void> {
  await apiClient.delete(`/api/sandbox/${id}`);
}
