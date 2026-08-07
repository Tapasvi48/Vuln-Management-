import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, computed_field

from app.prioritization.exploit_intel import classify_sources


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
    # Per-CVE evidence: {CVE: {cvss_v3, cwe_ids, in_the_wild, weaponized, poc}}, each tier a list
    # of {source, links}. See app/sandbox/enrich.py::_build_cve_evidence.
    cve_evidence: dict = {}
    in_vulncheck_kev: bool = False
    active_exploitation: bool = False
    nvd_poc: bool = False
    evidence_cve_count: int = 0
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

    # Derived, three-tier classification so the UI never labels a PoC as a public exploit.
    # See app/prioritization/exploit_intel.classify_sources - the single source of truth.
    @computed_field  # type: ignore[prop-decorator]
    @property
    def exploited_in_wild(self) -> bool:
        """Confirmed exploitation in the wild: CISA KEV, VulnCheck KEV, or GreyNoise."""
        return bool(self.is_kev or self.in_vulncheck_kev or self.active_exploitation)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def weaponized_exploit_sources(self) -> list[str]:
        """Ready-to-run public exploits (Metasploit, ExploitDB) for this finding."""
        return classify_sources(self.exploit_sources)["weaponized"]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def poc_sources(self) -> list[str]:
        """Proof-of-concept sources (Nuclei, GitHub, trickest, Sploitus, AttackerKB). A weak
        NVD/CIRCL reference is carried separately in `nvd_poc`."""
        return classify_sources(self.exploit_sources)["poc"]


class BatchStatusOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    status: str
    total: int
    done_count: int
    error_message: str | None
