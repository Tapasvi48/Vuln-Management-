import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, field_validator

from app.prioritization.ai_scorer import BUCKETS

MATCH_TYPES = {"cve", "plugin_id", "vulnerability_name_contains", "cpe_product"}


class SopRuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    match_type: str
    match_value: str
    priority_bucket: str
    rationale: str | None
    is_active: bool
    priority: int
    created_at: datetime
    updated_at: datetime
    #: How many ingested findings this rule has already re-rated. Counted from
    #: normalized_finding.sop_rule_name — the ingestion-time record of the override — so it
    #: answers "is this rule doing anything", which the rule text alone cannot.
    #: Historical: it reflects the uploads done so far, not a re-match against current rules.
    matched_finding_count: int = 0


class SopRuleCreate(BaseModel):
    name: str
    match_type: str
    match_value: str
    priority_bucket: str
    rationale: str | None = None
    is_active: bool = True
    priority: int = 100

    @field_validator("match_type")
    @classmethod
    def _validate_match_type(cls, value: str) -> str:
        if value not in MATCH_TYPES:
            raise ValueError(f"match_type must be one of {sorted(MATCH_TYPES)}")
        return value

    @field_validator("priority_bucket")
    @classmethod
    def _validate_priority_bucket(cls, value: str) -> str:
        if value not in BUCKETS:
            raise ValueError(f"priority_bucket must be one of {BUCKETS}")
        return value


class SopRuleUpdate(BaseModel):
    name: str | None = None
    match_type: str | None = None
    match_value: str | None = None
    priority_bucket: str | None = None
    rationale: str | None = None
    is_active: bool | None = None
    priority: int | None = None

    @field_validator("match_type")
    @classmethod
    def _validate_match_type(cls, value: str | None) -> str | None:
        if value is not None and value not in MATCH_TYPES:
            raise ValueError(f"match_type must be one of {sorted(MATCH_TYPES)}")
        return value

    @field_validator("priority_bucket")
    @classmethod
    def _validate_priority_bucket(cls, value: str | None) -> str | None:
        if value is not None and value not in BUCKETS:
            raise ValueError(f"priority_bucket must be one of {BUCKETS}")
        return value
