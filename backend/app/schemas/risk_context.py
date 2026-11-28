import uuid
from datetime import date, datetime

from pydantic import BaseModel, ConfigDict, Field


class TelecomIntelOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    cve_id: str
    campaign: str | None
    source: str | None
    url: str | None
    note: str | None
    origin: str
    is_active: bool
    created_at: datetime | None = None
    # Vulnerabilities in the platform that carry this CVE right now.
    affected_vulnerabilities: int = 0


class TelecomIntelIn(BaseModel):
    cve_id: str
    campaign: str | None = None
    source: str | None = None
    url: str | None = None
    note: str | None = None
    is_active: bool = True


class WeaknessPatternOut(BaseModel):
    id: str
    label: str
    why: str
    affected_vulnerabilities: int = 0


class TelecomIntelListOut(BaseModel):
    entries: list[TelecomIntelOut]
    patterns: list[WeaknessPatternOut]


class ControlScope(BaseModel):
    node_types: list[str] = []
    lobs: list[str] = []
    cves: list[str] = []
    plugin_ids: list[str] = []
    name_contains: str = ""


class ControlIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    description: str | None = None
    reduction_pct: int = Field(default=20, ge=5, le=90)
    scope: ControlScope = ControlScope()
    is_active: bool = True
    review_by: date | None = None


class ControlOut(BaseModel):
    id: uuid.UUID
    name: str
    description: str | None
    reduction_pct: int
    scope: ControlScope
    is_active: bool
    review_by: date | None
    # Past its review date: it no longer applies until someone re-confirms it.
    expired: bool = False
    # Vulnerabilities this control currently covers.
    covered_vulnerabilities: int = 0


class ControlOptionsOut(BaseModel):
    """Values to offer in the scope pickers, drawn from the estate itself."""

    node_types: list[str]
    lobs: list[str]
