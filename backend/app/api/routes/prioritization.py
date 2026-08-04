"""How much of the estate is actually prioritized, and how to close the gap.

The platform has always been able to say what a vulnerability's priority is. It could not say
how that priority was arrived at *in aggregate* - specifically, how many groups the AI tier
never scored, and why. That matters because the AI tier fails open: when the model is
unreachable every finding still gets a deterministic score and the run reports success, so an
estate can be 100% "prioritized" with 0% AI input and nothing says so.
"""

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy import case, func, true
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.db.session import SessionLocal
from app.models.vulnerability_group import VulnerabilityGroup
from app.prioritization.backfill import pending_ai_dedup_keys, run_ai_backfill
from app.schemas.prioritization import AiBackfillStatus, PrioritizationCoverage, SourceCount
from app.settings_store import (
    get_ai_backfill_progress,
    get_ai_config,
    get_ollama_last_error,
    get_prioritization_tiers,
)

router = APIRouter(prefix="/api/prioritization", tags=["prioritization"])


def _backfill_status(progress: dict | None) -> AiBackfillStatus:
    if not progress:
        return AiBackfillStatus()
    return AiBackfillStatus(
        status=progress.get("status", "idle"),
        total=int(progress.get("total") or 0),
        done=int(progress.get("done") or 0),
        ai_scored=int(progress.get("ai_scored") or 0),
        fell_back=int(progress.get("fell_back") or 0),
        started_at=progress.get("started_at"),
        finished_at=progress.get("finished_at"),
        error=progress.get("error"),
        note=progress.get("note"),
        rank_source=progress.get("rank_source"),
    )


def _blocked_reason(db: Session) -> str | None:
    """Why the AI tier is not scoring, in the operator's terms.

    Two genuinely different causes, and the fix differs: the tier is switched off (a choice),
    or the model is failing (a fault). Returning None means there is nothing standing in the
    way - anything still unscored simply has not been run yet.
    """
    if not get_prioritization_tiers(db).get("ai_reasoning", True):
        return (
            "The AI reasoning tier is switched off in Scoring settings, so no vulnerability "
            "is sent to the model."
        )
    last_error = get_ollama_last_error(db)
    if last_error:
        config = get_ai_config(db)
        return (
            f"The last model call failed: {last_error.get('message', 'unknown error')} "
            f"(model {config.get('ai_model')} at {config.get('ollama_base_url')}). "
            "Findings scored while this persists fall back to the deterministic heuristic."
        )
    return None


@router.get("/coverage", response_model=PrioritizationCoverage)
def get_coverage(
    lob: str | None = None, db: Session = Depends(get_db)
) -> PrioritizationCoverage:
    """Scored / AI-scored / ranked counts, plus why the AI-less ones are AI-less.

    Pass `lob` to scope every count to one line of business - the LOB workspace uses this to
    show that LOB's own coverage. The backfill status and blocked_reason stay global: there
    is one worker pool and one model, so "the model is down" is not a per-LOB fact.
    """
    scope = VulnerabilityGroup.lob == lob if lob is not None else true()

    total, ai_scored, ranked, scored = db.query(
        func.count(VulnerabilityGroup.id),
        func.count(VulnerabilityGroup.ai_risk_score),
        func.count(VulnerabilityGroup.ai_rank),
        func.count(case((VulnerabilityGroup.priority_bucket.isnot(None), 1))),
    ).filter(scope).one()

    by_source = [
        SourceCount(source=source or "unscored", count=count)
        for source, count in db.query(
            VulnerabilityGroup.priority_source, func.count(VulnerabilityGroup.id)
        )
        .filter(scope)
        .group_by(VulnerabilityGroup.priority_source)
        .order_by(func.count(VulnerabilityGroup.id).desc())
        .all()
    ]

    # pending_dedup_keys is only meaningful estate-wide (a dedup_key spans LOBs), so the
    # scoped view reports this LOB's own AI-less group count as the actionable number.
    pending = (
        total - ai_scored if lob is not None else len(pending_ai_dedup_keys(db))
    )

    return PrioritizationCoverage(
        total_groups=total,
        scored=scored,
        unscored=total - scored,
        ai_scored=ai_scored,
        ai_pending=total - ai_scored,
        ranked=ranked,
        pending_dedup_keys=pending,
        by_source=by_source,
        blocked_reason=_blocked_reason(db),
        backfill=_backfill_status(get_ai_backfill_progress(db)),
    )


@router.post("/backfill-ai", response_model=AiBackfillStatus)
def start_ai_backfill(
    background_tasks: BackgroundTasks, db: Session = Depends(get_db)
) -> AiBackfillStatus:
    """Score only the AI-less groups, then re-rank the estate.

    Deliberately starts even when the model is known to be down: a partial outage still makes
    progress, and the run reports exactly how many came back with an AI score versus fell back
    - which is more useful than refusing and telling the operator nothing about the rest.
    """
    current = get_ai_backfill_progress(db)
    if current is not None and current.get("status") == "running":
        raise HTTPException(status_code=409, detail="An AI backfill is already in progress")

    background_tasks.add_task(run_ai_backfill, SessionLocal)
    return AiBackfillStatus(status="running", total=len(pending_ai_dedup_keys(db)))


@router.get("/backfill-ai/status", response_model=AiBackfillStatus)
def backfill_status(db: Session = Depends(get_db)) -> AiBackfillStatus:
    return _backfill_status(get_ai_backfill_progress(db))
