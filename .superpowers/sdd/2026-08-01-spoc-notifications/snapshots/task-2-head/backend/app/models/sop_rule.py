import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

# match_type values and what match_value is matched against:
#   cve                       -> exact match against a CVE id in the group's cve_list
#   plugin_id                 -> exact match against any instance's raw_finding.plugin_id
#   vulnerability_name_contains -> case-insensitive substring of vulnerability_name
#   cpe_product                -> exact match against software_product


class SopRule(Base):
    """Admin-defined prioritization rule book, evaluated before AI scoring.

    Rules are evaluated in `priority` order (ascending); the first active match wins and
    the group is never sent to the AI scorer. See app/prioritization/sop_matcher.py.
    """

    __tablename__ = "sop_rule"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(String(255))
    match_type: Mapped[str] = mapped_column(String(32))
    match_value: Mapped[str] = mapped_column(String(512))
    priority_bucket: Mapped[str] = mapped_column(String(16))  # critical|high|medium|low
    rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    priority: Mapped[int] = mapped_column(Integer, default=100)  # evaluation order, lower first
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
