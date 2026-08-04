"""Background job for the Prioritization Test POC: score a hand-picked batch of groups,
then AI-rank them into a remediation order.

At ~1-2 minutes of Ollama time per vulnerability, a 50-100 item batch takes hours - far too
long for a synchronous request. So the run executes as a FastAPI BackgroundTask, writing
progress and finally the full ranked results into AppSetting (PRIORITIZATION_TEST_RESULT_KEY),
which the Ranked Results page polls. One slot: starting a new run overwrites the last one.

Cancellation reuses the cooperative prioritization cancel flag (same one the global
reprioritize job honors), checked once per dedup_key.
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
    PRIORITIZATION_TEST_RESULT_KEY,
    clear_prioritization_cancel,
    get_ai_config,
    get_criticality_rules,
    get_scoring_config,
    get_prioritization_tiers,
    is_prioritization_cancelled,
    set_setting,
)

logger = logging.getLogger(__name__)


def _set_progress(db: Session, payload: dict) -> None:
    set_setting(db, PRIORITIZATION_TEST_RESULT_KEY, payload)


def run_rank_test(session_factory: Callable[[], Session], group_ids: list[str]) -> None:
    db: Session = session_factory()
    started_at = datetime.now(timezone.utc).isoformat()
    try:
        clear_prioritization_cancel(db)

        groups = (
            db.query(VulnerabilityGroup).filter(VulnerabilityGroup.id.in_(group_ids)).all()
        )
        if not groups:
            _set_progress(db, {"status": "failed", "error": "No matching groups found"})
            return

        ai_config = get_ai_config(db)
        tiers = get_prioritization_tiers(db)
        criticality_rules = get_criticality_rules(db)
        # Read once, then passed into every score_dedup_key call below - see the same hoist in
        # app/prioritization/pipeline.py::prioritize_dedup_keys.
        scoring_config = get_scoring_config(db)

        # Score by dedup_key like every other prioritization path: groups sharing a key are
        # scored once together and all get the same result.
        dedup_keys = sorted({g.dedup_key for g in groups})
        total = len(dedup_keys)
        _set_progress(
            db,
            {"status": "running", "phase": "scoring", "total": total, "done": 0, "started_at": started_at},
        )

        results_by_dedup_key = {}
        for done, dedup_key in enumerate(dedup_keys, start=1):
            if is_prioritization_cancelled(db):
                _set_progress(
                    db,
                    {
                        "status": "cancelled",
                        "total": total,
                        "done": done - 1,
                        "started_at": started_at,
                        "finished_at": datetime.now(timezone.utc).isoformat(),
                    },
                )
                logger.info("Rank test run cancelled after %d/%d dedup_key(s)", done - 1, total)
                return

            key_groups = (
                db.query(VulnerabilityGroup)
                .filter(VulnerabilityGroup.dedup_key == dedup_key)
                .all()
            )
            result = score_dedup_key(
                db,
                key_groups,
                ai_config,
                tiers=tiers,
                scoring_config=scoring_config,
                criticality_rules=criticality_rules,
            )
            for g in key_groups:
                _apply_score_result(g, result)
            db.commit()
            results_by_dedup_key[dedup_key] = result

            _set_progress(
                db,
                {"status": "running", "phase": "scoring", "total": total, "done": done, "started_at": started_at},
            )

        _set_progress(
            db,
            {"status": "running", "phase": "ranking", "total": total, "done": total, "started_at": started_at},
        )

        for g in groups:
            db.refresh(g)

        # Per-group resolved criticality (best field-rule match, per-asset override, else the
        # 5/10 default) - what the AI ranker sees as context for "how important is this box".
        criticality_by_group = {
            str(g.id): resolve_node_criticality(db, [g.id], criticality_rules) for g in groups
        }

        rank_items = [
            RankItem(
                group_id=str(g.id),
                vulnerability_name=g.vulnerability_name,
                priority_bucket=results_by_dedup_key[g.dedup_key].priority_bucket,
                priority_source=results_by_dedup_key[g.dedup_key].priority_source,
                max_severity=g.max_severity,
                host_count=g.host_count,
                node_type=g.node_type,
                criticality_weight=criticality_by_group[str(g.id)],
                ai_risk_score=results_by_dedup_key[g.dedup_key].ai_risk_score,
                exploit_sources=results_by_dedup_key[g.dedup_key].exploit_sources,
                is_kev=results_by_dedup_key[g.dedup_key].is_kev,
                epss_score=results_by_dedup_key[g.dedup_key].epss_score,
            )
            for g in groups
        ]
        rank_result = rank_with_ollama(
            base_url=ai_config["ollama_base_url"],
            model=ai_config["ai_model"],
            items=rank_items,
            environment_context=ai_config.get("environment_context", ""),
            on_error=lambda msg: _record_ollama_error(db, msg),
        )
        rank_by_group_id = {
            gid: (position + 1, rank_result.rationales[gid])
            for position, gid in enumerate(rank_result.order)
        }

        # Persist the rank + remark onto every group in the batch so each vulnerability
        # carries a visible "why this rank / why this risk score" explanation even after the
        # transient test-run result is overwritten by a later run.
        for g in groups:
            ai_rank, ai_rank_rationale = rank_by_group_id.get(str(g.id), (None, None))
            g.ai_rank = ai_rank
            g.ai_rank_rationale = ai_rank_rationale
        db.commit()

        results = []
        for g in groups:
            score = results_by_dedup_key[g.dedup_key]
            ai_rank, ai_rank_rationale = rank_by_group_id.get(str(g.id), (None, None))
            results.append(
                {
                    "group_id": str(g.id),
                    "vulnerability_name": g.vulnerability_name,
                    "host_count": g.host_count,
                    "node_type": g.node_type,
                    "max_severity": g.max_severity,
                    "criticality_weight": criticality_by_group[str(g.id)],
                    "priority_bucket": score.priority_bucket,
                    "priority_source": score.priority_source,
                    "priority_rationale": score.priority_rationale,
                    "exploit_sources": score.exploit_sources,
                    "exploit_links": score.exploit_links,
                    "tags": score.tags,
                    "epss_score": score.epss_score,
                    "is_kev": score.is_kev,
                    "ai_risk_score": score.ai_risk_score,
                    "ai_rank": ai_rank,
                    "ai_rank_rationale": ai_rank_rationale,
                    "rank_source": rank_result.source,
                }
            )

        _set_progress(
            db,
            {
                "status": "complete",
                "total": total,
                "done": total,
                "started_at": started_at,
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "rank_source": rank_result.source,
                "results": results,
            },
        )
        logger.info(
            "Rank test run complete: %d group(s), rank_source=%s", len(results), rank_result.source
        )
    except Exception as exc:
        logger.exception("run_rank_test failed")
        db.rollback()
        _set_progress(
            db,
            {
                "status": "failed",
                "error": str(exc)[:1000],
                "started_at": started_at,
                "finished_at": datetime.now(timezone.utc).isoformat(),
            },
        )
    finally:
        db.close()
