from pydantic import BaseModel


class SourceCount(BaseModel):
    source: str  # sop | sop_adjusted | public_exploit | ai_reasoning | heuristic | unscored
    count: int


class AiBackfillStatus(BaseModel):
    """Progress and outcome of an AI backfill run.

    `done` counts attempts, not successes. The pair that matters is ai_scored/fell_back: a run
    that attempts 24 and scores 6 has to be able to say so, because the alternative - calling
    it "complete" - is how an estate ends up looking prioritized with no AI input in it.
    """

    status: str = "idle"  # idle | running | complete | cancelled | failed
    total: int = 0
    done: int = 0
    ai_scored: int = 0
    fell_back: int = 0
    started_at: str | None = None
    finished_at: str | None = None
    error: str | None = None
    note: str | None = None
    #: "ai" when the model produced the remediation order, "heuristic" when it fell back.
    rank_source: str | None = None


class PrioritizationCoverage(BaseModel):
    total_groups: int
    scored: int
    unscored: int
    ai_scored: int
    ai_pending: int
    ranked: int
    #: Model calls a backfill would make - one per dedup_key, not per group.
    pending_dedup_keys: int
    by_source: list[SourceCount]
    #: Why the AI-less groups are AI-less, or null when nothing is blocking.
    blocked_reason: str | None
    backfill: AiBackfillStatus
