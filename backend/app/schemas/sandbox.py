import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class SandboxBatchOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    status: str
    total: int
    done_count: int
    error_message: str | None
    created_at: datetime
    finished_at: datetime | None


class SandboxVulnOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    batch_id: uuid.UUID
    ip_address: str | None
    host_name: str | None
    node_type: str
    vulnerability_name: str
    reporter_severity: str | None
    reporter_risk: str | None
    closure_action_plan: str | None
    timeline: str | None
    cve_list: list[str]
    resolution_source: str | None
    max_cvss_v3: float | None
    cwe_ids: list[str]
    epss_score: float | None
    is_kev: bool
    exploit_sources: list[str]
    exploit_links: dict
    in_vulncheck_kev: bool = False
    active_exploitation: bool = False
    risk_score: float | None
    score_breakdown: dict
    priority_bucket: str | None
    ai_exploitation_assessment: str | None
    ai_exploitability_score: float | None
    ai_risk_score: int | None
    ai_rationale: str | None
    ai_only: bool
    assess_error: str | None
    created_at: datetime


class BatchStatusOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    status: str
    total: int
    done_count: int
    error_message: str | None
