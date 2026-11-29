from pydantic import BaseModel, Field


class SignalMeta(BaseModel):
    """Static description of one scoring signal, so the settings page renders labels and help
    text from the scorer itself rather than duplicating them in the frontend."""

    key: str
    label: str
    help: str


class EvidenceTierMeta(BaseModel):
    key: str
    label: str


class ScoringConfigBody(BaseModel):
    """The editable configuration. Every field optional so a panel can PUT just its own slice."""

    weights: dict[str, float] | None = None
    no_evidence_weights: dict[str, float] | None = None
    evidence_tiers: dict[str, float] | None = None
    thresholds: dict[str, float] | None = None
    options: dict | None = None


class ScoringConfigOut(BaseModel):
    weights: dict[str, float]
    no_evidence_weights: dict[str, float]
    evidence_tiers: dict[str, float]
    thresholds: dict[str, float]
    options: dict
    # Metadata for rendering the page - labels, help text and the defaults, so the UI can offer
    # "reset to recommended" without hardcoding numbers that live in scoring.py.
    signals: list[SignalMeta]
    evidence_tier_meta: list[EvidenceTierMeta]
    default_weights: dict[str, float]
    default_no_evidence_weights: dict[str, float]
    default_evidence_tiers: dict[str, float]
    default_thresholds: dict[str, float]
    # How a CVE CrowdStrike does not rate gets its Critical/High/Medium/Low rating.
    public_rating_rules: list[dict] = []


class ScoreContributionOut(BaseModel):
    key: str
    label: str
    weight: float
    normalized: float
    points: float
    detail: str


class ScorePreviewIn(BaseModel):
    """A hypothetical finding, for the "try it" panel on the settings page."""

    epss_score: float | None = Field(default=None, ge=0, le=1)
    epss_percentile: float | None = Field(default=None, ge=0, le=1)
    cvss_v3: float | None = Field(default=None, ge=0, le=10)
    node_criticality: int | None = Field(default=None, ge=1, le=10)
    # CRITICAL/HIGH/MEDIUM/LOW, or null for "CrowdStrike has no rating".
    exprt_rating: str | None = None
    host_count: int = Field(default=1, ge=0)
    # Fraction a compensating control takes off, to preview its effect.
    control_reduction: float = Field(default=0.0, ge=0, le=1)
    evidence: list[str] = Field(default_factory=list)
    # When given, previews against these weights instead of the saved ones - lets the page show
    # the effect of an edit before it is saved.
    weights: dict[str, float] | None = None
    no_evidence_weights: dict[str, float] | None = None
    # Unsaved options edits - currently the per-signal on/off toggles.
    enabled_signals: list[str] | None = None


class ScorePreviewOut(BaseModel):
    score: float
    bucket: str
    evidence_tier: str | None
    evidence_strength: float
    weights_used: dict[str, float]
    contributions: list[ScoreContributionOut]
