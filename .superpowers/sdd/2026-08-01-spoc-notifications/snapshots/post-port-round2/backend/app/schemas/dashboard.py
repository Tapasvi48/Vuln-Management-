import uuid

from pydantic import BaseModel


class CountBucket(BaseModel):
    key: str
    count: int


class ConflictingGroupRow(BaseModel):
    group_id: uuid.UUID
    dedup_key: str
    vulnerability_name: str
    lob: str
    owner: str | None
    solution_status: str


class DashboardSummary(BaseModel):
    total_groups: int
    total_raw_findings: int
    by_severity: list[CountBucket]
    by_priority_bucket: list[CountBucket]
    by_owner: list[CountBucket]
    by_lob: list[CountBucket]
    by_node_type: list[CountBucket]
    by_solution_status: list[CountBucket]
    conflicting_status: list[ConflictingGroupRow]


class BreakdownRow(BaseModel):
    key: str  # a value of the group_by field (e.g. an owner/person, an OEM)
    total: int
    statuses: list[CountBucket]  # counts within this key, split by the status dimension


class DashboardBreakdown(BaseModel):
    lob: str | None
    group_by: str
    status_dimension: str
    rows: list[BreakdownRow]
