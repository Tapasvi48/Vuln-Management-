"""Re-score only the vulnerabilities the AI never got to, then re-rank the estate.

Why this exists as its own job rather than "just run reprioritize again": the AI tier is the
one part of scoring that can silently do nothing. When Ollama is unreachable, every finding
still gets a deterministic score and the run reports success - so an estate can be fully
"prioritized" with zero AI input and nothing anywhere says so. Re-running the whole estate to
fix that is wasteful (it re-scores thousands of groups that already have their AI judgment)
and, on a local model at ~90s per call, effectively never finishes.

So this job:
  * selects only dedup_keys where some group still has no ai_risk_score,
  * scores those, counting how many actually came back with an AI score and how many fell
    through to the heuristic,
  * re-ranks the WHOLE estate afterwards, because rank is a total ordering - backfilling ten
    groups changes where the other nine hundred sit relative to them,
  * and records the honest outcome either way. A run that attempts 24 and scores 6 says so,
    rather than reporting "complete".
"""

import logging
from collections.abc import Callable
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.vulnerability_group import VulnerabilityGroup
from app.prioritization.ollama_ranker import RankItem, rank_with_ollama
from app.prioritization.pipeline import (
    _apply_score_result,
    _record_ollama_error,
    resolve_node_criticality,
    score_dedup_key,
)
from app.settings_store import (
    AI_BACKFILL_PROGRESS_KEY,
    clear_prioritization_cancel,
    get_ai_config,
    get_criticality_rules,
    get_prioritization_tiers,
    get_scoring_config,
    is_prioritization_cancelled,
    set_setting,
)

logger = logging.getLogger(__name__)


def pending_ai_dedup_keys(db: Session) -> list[str]:
    """dedup_keys with at least one group the AI has not scored.

    Keyed by dedup_key, not group id, because scoring is per dedup_key: one AI call covers
    every group sharing it, across LOBs and owners.
    """
    rows = (
        db.query(VulnerabilityGroup.dedup_key)
        .filter(VulnerabilityGroup.ai_risk_score.is_(None))
        .distinct()
        .all()
    )
    return sorted(row[0] for row in rows)


def _write(db: Session, payload: dict) -> None:
    set_setting(db, AI_BACKFILL_PROGRESS_KEY, payload)


def run_ai_backfill(session_factory: Callable[[], Session]) -> None:
    """Score the AI-less groups, then re-rank everything. Safe to run with the model down -
    it reports how little it managed rather than failing."""
    db: Session = session_factory()
    started_at = datetime.now(timezone.utc).isoformat()
    keys: list[str] = []
    attempted = 0
    ai_scored = 0

    def snapshot(status: str, **extra) -> dict:
        return {
            "status": status,
            "total": len(keys),
            "done": attempted,
            "ai_scored": ai_scored,
            "fell_back": attempted - ai_scored,
            "started_at": started_at,
            **extra,
        }

    try:
        clear_prioritization_cancel(db)
        keys = pending_ai_dedup_keys(db)
        _write(db, snapshot("running"))

        if not keys:
            _write(
                db,
                snapshot(
                    "complete",
                    finished_at=datetime.now(timezone.utc).isoformat(),
                    note="Every vulnerability already carries an AI risk score.",
                ),
            )
            return

        ai_config = get_ai_config(db)
        tiers = get_prioritization_tiers(db)
        scoring_config = get_scoring_config(db)
        criticality_rules = get_criticality_rules(db)

        cancelled = False
        for dedup_key in keys:
            if is_prioritization_cancelled(db):
                cancelled = True
                break

            groups = (
                db.query(VulnerabilityGroup)
                .filter(VulnerabilityGroup.dedup_key == dedup_key)
                .all()
            )
            if not groups:
                continue

            result = score_dedup_key(
                db,
                groups,
                ai_config,
                tiers=tiers,
                scoring_config=scoring_config,
                criticality_rules=criticality_rules,
            )
            for group in groups:
                _apply_score_result(group, result)
            db.commit()

            attempted += 1
            # The distinction the whole panel exists to show: the model answered, or it did
            # not and the deterministic score stood in for it.
            if result.ai_risk_score is not None:
                ai_scored += 1
            _write(db, snapshot("running"))

        rank_source = _rerank_everything(db, ai_config, criticality_rules)

        _write(
            db,
            snapshot(
                "cancelled" if cancelled else "complete",
                finished_at=datetime.now(timezone.utc).isoformat(),
                rank_source=rank_source,
            ),
        )
    except Exception as exc:  # noqa: BLE001 - the reason is what the operator needs
        logger.exception("run_ai_backfill failed")
        _write(
            db,
            snapshot(
                "failed",
                finished_at=datetime.now(timezone.utc).isoformat(),
                error=f"{type(exc).__name__}: {exc}",
            ),
        )
    finally:
        db.close()


def _rerank_everything(db: Session, ai_config: dict, criticality_rules: dict) -> str:
    """One ranking call over every group, so the new scores land in a single total order.

    Ranking a subset would be meaningless: rank 1..N is relative, and backfilled groups have
    to be placed against the ones that were already scored, not numbered among themselves.
    """
    groups = db.query(VulnerabilityGroup).all()
    if not groups:
        return "none"

    criticality_by_group = {
        str(g.id): resolve_node_criticality(db, [g.id], criticality_rules) for g in groups
    }
    items = [
        RankItem(
            group_id=str(g.id),
            vulnerability_name=g.vulnerability_name,
            priority_bucket=g.priority_bucket or "medium",
            priority_source=g.priority_source,
            max_severity=g.max_severity,
            host_count=g.host_count,
            node_type=g.node_type,
            criticality_weight=criticality_by_group[str(g.id)],
            ai_risk_score=g.ai_risk_score,
            exploit_sources=g.exploit_sources or [],
            is_kev=g.is_kev,
            epss_score=g.epss_score,
        )
        for g in groups
    ]

    result = rank_with_ollama(
        base_url=ai_config["ollama_base_url"],
        model=ai_config["ai_model"],
        items=items,
        environment_context=ai_config.get("environment_context", ""),
        on_error=lambda msg: _record_ollama_error(db, msg),
    )
    positions = {gid: position + 1 for position, gid in enumerate(result.order)}
    for group in groups:
        group.ai_rank = positions.get(str(group.id))
        group.ai_rank_rationale = result.rationales.get(str(group.id))
    db.commit()
    return result.source
