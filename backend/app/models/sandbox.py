"""Sandbox vulnerability assessment: an ad-hoc CSV upload (SandboxBatch) of rows
(SandboxVuln) enriched and scored with the same primitives as the main pipeline but stored
apart from vulnerability_group/LOB. RlsaCveCache memoizes OSV.dev advisory->CVE lookups."""

import uuid
from datetime import datetime

from sqlalchemy import ARRAY, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class SandboxBatch(Base):
    __tablename__ = "sandbox_batch"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(16), default="uploaded")
    total: Mapped[int] = mapped_column(Integer, default=0)
    done_count: Mapped[int] = mapped_column(Integer, default=0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SandboxVuln(Base):
    __tablename__ = "sandbox_vuln"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    batch_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("sandbox_batch.id", ondelete="CASCADE"), index=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    host_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    node_type: Mapped[str] = mapped_column(String(128), default="")
    vulnerability_name: Mapped[str] = mapped_column(String(1024))
    reporter_severity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    reporter_risk: Mapped[str | None] = mapped_column(String(64), nullable=True)
    closure_action_plan: Mapped[str | None] = mapped_column(Text, nullable=True)
    timeline: Mapped[str | None] = mapped_column(String(128), nullable=True)
    cve_list: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    resolution_source: Mapped[str | None] = mapped_column(String(16), nullable=True)
    max_cvss_v3: Mapped[float | None] = mapped_column(Float, nullable=True)
    cwe_ids: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_kev: Mapped[bool] = mapped_column(Boolean, default=False)
    exploit_sources: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    exploit_links: Mapped[dict] = mapped_column(JSONB, default=dict)
    # Per-CVE evidence so the UI can say "this CVE was found in feeds X, Y (with links)" instead
    # of one union across a multi-CVE finding. Shape per CVE: {cvss_v3, cwe_ids, in_the_wild,
    # weaponized, poc} where each tier is a list of {source, links}. Built in app/sandbox/enrich.py.
    cve_evidence: Mapped[dict] = mapped_column(JSONB, default=dict)
    # Cached so prioritization can be run as a second phase without re-hitting feeds. These are
    # fed into the same Signals/floor logic the main pipeline uses.
    in_vulncheck_kev: Mapped[bool] = mapped_column(Boolean, default=False)
    active_exploitation: Mapped[bool] = mapped_column(Boolean, default=False)
    # NVD lists an "Exploit"-tagged reference for a resolved CVE (weak evidence, no bucket
    # floor - see app/prioritization/pipeline.py::_evidence_set).
    nvd_poc: Mapped[bool] = mapped_column(Boolean, default=False)
    # How many distinct CVEs behind this finding carry any exploitation evidence at all
    # (KEV/exploit feeds/PoC references). 0 when no resolved CVE has evidence, 1 in the common
    # single-CVE case, >1 when the finding spans several independently-evidenced CVEs. Used to
    # apply the evidence_cluster_boost scoring option.
    evidence_cve_count: Mapped[int] = mapped_column(Integer, default=0)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    score_breakdown: Mapped[dict] = mapped_column(JSONB, default=dict)
    priority_bucket: Mapped[str | None] = mapped_column(String(16), nullable=True)
    ai_exploitation_assessment: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ai_rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Numeric 0-100 "how exploitable is this" opinion from the AI model (the categorical
    # exploitation_assessment above is its coarse form). Null only when the model was unreachable.
    ai_exploitability_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    ai_risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ai_only: Mapped[bool] = mapped_column(Boolean, default=False)
    assess_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class RlsaCveCache(Base):
    __tablename__ = "rlsa_cve_cache"

    advisory_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    cve_ids: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
