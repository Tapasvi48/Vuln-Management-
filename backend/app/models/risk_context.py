"""Context that changes how a vulnerability is prioritized but is not itself a finding:
telecom-specific threat intelligence and compensating controls."""

import uuid
from datetime import date, datetime

from sqlalchemy import Boolean, Date, DateTime, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class TelecomIntelEntry(Base):
    """A CVE known to have been used against telecom operators, with where that is recorded.

    Seeded from published advisories (see app/prioritization/telecom_intel.py), then
    maintained by the security team: added by hand or imported from a CSV when a GSMA
    bulletin, a vendor PSIRT notice or an incident report names a CVE. A CVE listed here
    earns the telecom_campaign evidence tier.
    """

    __tablename__ = "telecom_intel_entry"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    # Who used it / which campaign, e.g. "Salt Typhoon".
    campaign: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Where it is recorded, e.g. "CISA AA25-239A".
    source: Mapped[str | None] = mapped_column(String(255), nullable=True)
    url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    # seed | manual | import
    origin: Mapped[str] = mapped_column(String(16), default="manual")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class CompensatingControl(Base):
    """A control that lowers the real risk of the vulnerabilities it covers.

    `scope` says what it covers; every field given must match (AND), and within a field any
    listed value matches (OR). An empty scope matches nothing - a control must say what it
    protects. Shape:
        {"node_types": [...], "lobs": [...], "cves": [...], "plugin_ids": [...],
         "name_contains": "..."}
    node_types match the inventory value or the telecom catalog entry it resolves to, so
    one control scoped to "HSS" covers "vHSS-FE" too.
    """

    __tablename__ = "compensating_control"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Percentage taken off the risk score of a covered vulnerability (capped by the
    # max_control_reduction scoring option).
    reduction_pct: Mapped[int] = mapped_column(Integer, default=20)
    scope: Mapped[dict] = mapped_column(JSONB, default=dict)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    # A control is a claim that has to be re-checked; past this date it stops applying.
    review_by: Mapped[date | None] = mapped_column(Date, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class RiskException(Base):
    """An approved exception (SOD): this risk is accepted, by whom, why, and until when.

    One exception usually covers several vulnerabilities - a CVE across a node type, a
    plugin across a LOB, everything on a few hosts - so it carries a scope, matched the same
    way as a compensating control (app/prioritization/controls.py), plus `group_keys` and
    `hosts` for exceptions raised against specific vulnerabilities or IPs.

    `reference` is the business key (the SOD / ServiceNow number). Uploads and ServiceNow
    syncs upsert on it, so re-importing the same register updates rather than duplicates.
    While approved and in date, covered vulnerabilities are out of the SLA-breach counts.
    """

    __tablename__ = "risk_exception"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    reference: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    title: Mapped[str | None] = mapped_column(String(512), nullable=True)
    # approved | pending | rejected | withdrawn. Expiry is a date, not a status.
    status: Mapped[str] = mapped_column(String(16), default="approved")
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    approver: Mapped[str | None] = mapped_column(String(255), nullable=True)
    requested_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # {"cves", "plugin_ids", "name_contains", "node_types", "lobs", "hosts", "group_keys"}
    scope: Mapped[dict] = mapped_column(JSONB, default=dict)
    # manual | upload | servicenow
    source: Mapped[str] = mapped_column(String(16), default="manual")
    external_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    raw: Mapped[dict] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
