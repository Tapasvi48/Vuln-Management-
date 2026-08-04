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


class DashboardActivity(BaseModel):
    """Live deltas over a trailing window (default 7 days) plus standing totals.

    Backs the home-page "What's changed?" panels. The window buckets are computed the same
    way as the totals (single aggregate queries, no per-row loops), so the numbers reconcile.
    """

    new_groups: int
    new_groups_by_severity: list[CountBucket]
    remediated: int
    new_lobs: int
    new_hosts: int
    new_scans: int
    new_notifications: int
    total_groups: int
    total_raw_findings: int
    total_hosts: int
    total_lobs: int
    total_by_severity: list[CountBucket]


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


class DimensionOption(BaseModel):
    """One field the home page can slice its metrics by.

    `source` is where the values come from, and it is what the picker groups on:
      - "column"    a first-class VulnerabilityGroup column (LOB, owner, node type, ...)
      - "inventory" a template field mapped from the uploaded inventory (OEM, MSP, ...)
      - "custom"    a key found in vulnerability_group.custom_fields with no field
                    definition behind it yet (an inventory column mapped before the
                    template caught up)
    """

    field_key: str
    label: str
    source: str


class DimensionRow(BaseModel):
    """One value of a sliced field, with the open/remediated split behind it.

    "open" is every group whose solution_status is not `resolved`; the two counts always
    add up to `total`, so a row never leaves the reader wondering where the rest went.
    """

    key: str
    total: int
    open: int
    remediated: int
    open_critical: int
    open_high: int
    net_risk_score: float
    #: Groups the AI model has actually scored. The deterministic score always covers 100%,
    #: so this is the honest measure of how much of a LOB has been through the full pipeline.
    ai_scored: int
    #: Groups placed in a remediation order.
    ranked: int


class DimensionBreakdown(BaseModel):
    field_key: str
    label: str
    rows: list[DimensionRow]
    #: Values folded out of `rows` by the row limit, so the UI can say what it is not showing.
    truncated: int


class DashboardMetrics(BaseModel):
    """The home page's standing posture: what is open, what has been fixed, and who owns it.

    Distinct from DashboardActivity, which answers "what changed in the last N days". This
    one carries no time window - it is the current state of the estate.
    """

    total_groups: int
    total_open: int
    total_remediated: int
    total_hosts: int
    total_lobs: int
    hosts_with_open: int
    open_critical: int
    open_high: int
    open_by_severity: list[CountBucket]
    open_by_priority: list[CountBucket]
    by_solution_status: list[CountBucket]
    #: The LOB carrying the most open critical/high work - the "LOB-wise highest" callout.
    top_lob: DimensionRow | None
    lob_rows: list[DimensionRow]


class BreakdownRow(BaseModel):
    key: str  # a value of the group_by field (e.g. an owner/person, an OEM)
    total: int
    statuses: list[CountBucket]  # counts within this key, split by the status dimension


class DashboardBreakdown(BaseModel):
    lob: str | None
    group_by: str
    status_dimension: str
    rows: list[BreakdownRow]


class LobNetPrioritization(BaseModel):
    """One LOB's rolled-up priority posture: net risk = sum of weighted risk scores, with
    the severity/bucket mix that drives it. Sorted most-urgent-first so the home page can
    answer "which LOB needs attention first"."""

    lob: str
    group_count: int
    critical_count: int
    high_count: int
    by_bucket: list[CountBucket]
    avg_risk_score: float
    net_risk_score: float


class PrioritizedVulnerability(BaseModel):
    """One vulnerability as surfaced on the home page's net-prioritization view, with the
    remark explaining its position."""

    group_id: uuid.UUID
    vulnerability_name: str
    lob: str
    owner: str | None
    node_type: str
    max_severity: str
    priority_bucket: str | None
    risk_score: float | None
    ai_rank: int | None
    host_count: int
    is_kev: bool
    exploit_sources: list[str]
    remark: str | None  # the "why this risk score / rank" explanation


class NetPrioritization(BaseModel):
    lobs: list[LobNetPrioritization]
    top_vulnerabilities: list[PrioritizedVulnerability]
