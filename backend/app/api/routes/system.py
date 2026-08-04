"""Pipeline health, as one feed the notification centre can render.

Prioritization is a long background job made of parts that fail independently and quietly:
the model call degrades to a heuristic when Ollama is unreachable, a feed is skipped when its
API key is missing, and a run that dies leaves a `failed` record nobody looks at. Each of
those already leaves a trace somewhere in AppSetting - this endpoint is the one place that
reads all of them and says what it means.

Everything here is derived from current state on every request. There is no notification
table: an alert about a missing GreyNoise key must disappear the moment the key is saved,
and a stored queue would need its own invalidation rules to manage that.
"""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.config import settings
from app.schemas.system import SystemNotification, SystemNotificationsOut
from app.settings_store import (
    get_ai_config,
    get_ollama_last_error,
    get_prioritization_test_result,
    get_reprioritize_progress,
    get_secret,
)

router = APIRouter(prefix="/api/system", tags=["system"])

# Feeds that are silently skipped at scoring time when their key is absent. Keyless feeds
# (CISA KEV, ExploitDB, Metasploit, EPSS) can't be in this state, so they are not listed.
_KEYED_FEEDS = [
    ("vulncheck_api_key", "VulnCheck KEV", "the KEV superset"),
    ("greynoise_api_key", "GreyNoise", "live active-exploitation telemetry"),
]


def _elapsed(started_at: str | None, finished_at: str | None) -> str:
    if not started_at:
        return ""
    try:
        start = datetime.fromisoformat(started_at)
    except ValueError:
        return ""
    end = datetime.now(timezone.utc)
    if finished_at:
        try:
            end = datetime.fromisoformat(finished_at)
        except ValueError:
            pass
    seconds = max(0, int((end - start).total_seconds()))
    return f"{seconds // 60}m {seconds % 60}s" if seconds >= 60 else f"{seconds}s"


def _ranking_item(progress: dict | None) -> SystemNotification | None:
    """The full reprioritize run, whatever state it is in."""
    if not progress:
        return None

    status = progress.get("status", "idle")
    total = int(progress.get("total") or 0)
    done = int(progress.get("done") or 0)
    took = _elapsed(progress.get("started_at"), progress.get("finished_at"))

    if status == "running":
        return SystemNotification(
            id="ranking:running",
            level="info",
            title="Prioritization run in progress",
            detail=(
                f"Scored {done} of {total} vulnerability groups"
                + (f" · running for {took}" if took else "")
                + ". One model call per group, so this is slow on a local model."
            ),
            source="ranking",
            at=progress.get("started_at"),
            action_path="/vulnerabilities",
            action_label="Watch",
            progress=(done / total) if total else 0.0,
            progress_label=f"{done}/{total}",
        )

    if status == "failed":
        return SystemNotification(
            id="ranking:failed",
            level="error",
            title="Prioritization run failed",
            # The message the run actually died with. Runs that predate this field say so
            # rather than pretending there was no reason.
            detail=progress.get("error")
            or "No error detail was recorded for this run (it predates error capture).",
            source="ranking",
            at=progress.get("finished_at") or progress.get("started_at"),
            action_path="/settings",
            action_label="Check settings",
        )

    if status == "cancelled":
        return SystemNotification(
            id="ranking:cancelled",
            level="warning",
            title="Prioritization run was stopped",
            detail=f"Stopped after {done} of {total} groups. The rest keep their previous scores.",
            source="ranking",
            at=progress.get("finished_at"),
            action_path="/vulnerabilities",
            action_label="Run again",
        )

    if status == "complete":
        return SystemNotification(
            id="ranking:complete",
            level="success",
            title="Prioritization run finished",
            detail=f"Scored {total} vulnerability group{'' if total == 1 else 's'}"
            + (f" in {took}" if took else "")
            + ".",
            source="ranking",
            at=progress.get("finished_at"),
            action_path="/vulnerabilities",
            action_label="View results",
        )
    return None


def _test_run_item(result: dict | None) -> SystemNotification | None:
    """The Prioritization Test batch, which runs on the same engine but its own progress slot."""
    if not result:
        return None
    status = result.get("status")
    if status == "running":
        total = int(result.get("total") or 0)
        done = int(result.get("done") or 0)
        return SystemNotification(
            id="test-run:running",
            level="info",
            title="Prioritization test run in progress",
            detail=f"Scoring {done} of {total} selected groups.",
            source="ranking",
            at=result.get("started_at"),
            action_path="/settings/legacy/test/results",
            action_label="Watch",
            progress=(done / total) if total else 0.0,
            progress_label=f"{done}/{total}",
        )
    if status == "failed":
        return SystemNotification(
            id="test-run:failed",
            level="error",
            title="Prioritization test run failed",
            detail=result.get("error") or "The test run failed with no recorded reason.",
            source="ranking",
            at=result.get("finished_at") or result.get("started_at"),
            action_path="/settings/legacy/test",
            action_label="Try again",
        )
    return None


def _model_item(db: Session) -> SystemNotification | None:
    """The last thing the model actually did wrong.

    This is the alert that matters most in practice: when Ollama is unreachable the pipeline
    does NOT stop - every finding quietly falls back to the deterministic heuristic and the
    rationale reads "(AI scoring unavailable)". Without this line, a run can complete, look
    successful, and have had no AI input at all.
    """
    last_error = get_ollama_last_error(db)
    if not last_error:
        return None
    config = get_ai_config(db)
    return SystemNotification(
        id="model:last-error",
        level="error",
        title="The AI model call failed",
        detail=(
            f"{last_error.get('message', 'Unknown error')} "
            f"(model {config.get('ai_model')} at {config.get('ollama_base_url')}). "
            "Findings scored while this persists fall back to the deterministic heuristic — "
            "they are still scored, but with no AI signal."
        ),
        source="model",
        at=last_error.get("at"),
        action_path="/settings",
        action_label="Fix connection",
    )


def _feed_items(db: Session) -> list[SystemNotification]:
    items: list[SystemNotification] = []
    for key, label, what in _KEYED_FEEDS:
        if get_secret(db, key):
            continue
        items.append(
            SystemNotification(
                id=f"feeds:{key}",
                level="warning",
                title=f"{label} is not being queried",
                detail=(
                    f"No API key is configured, so {what} is skipped on every scoring run. "
                    "Scoring still works; it just has less exploit evidence to go on."
                ),
                source="feeds",
                action_path="/settings",
                action_label="Add key",
            )
        )
    return items


def _email_item() -> SystemNotification | None:
    if settings.smtp_host:
        return None
    return SystemNotification(
        id="email:not-configured",
        level="warning",
        title="Email sending is not configured",
        detail=(
            "SMTP_HOST is unset, so notifying a SPOC about a vulnerability will fail. "
            "Everything else in the pipeline is unaffected."
        ),
        source="email",
        action_path="/email-templates",
        action_label="Email templates",
    )


def _band(item: SystemNotification) -> int:
    """Which block of the feed an item belongs to.

    Sorting by recency alone buries a broken model under a run that finished later, so the
    band comes first. An in-flight job sits directly under hard errors — it is the only item
    that changes while the panel is open, and it is what the user opened the panel to see.
    """
    if item.level == "error":
        return 0
    if item.progress is not None:
        return 1
    return {"warning": 2, "info": 3, "success": 4}[item.level]


@router.get("/notifications", response_model=SystemNotificationsOut)
def list_notifications(db: Session = Depends(get_db)) -> SystemNotificationsOut:
    """Everything currently worth telling the operator about the pipeline."""
    progress = get_reprioritize_progress(db)
    test_result = get_prioritization_test_result(db)

    candidates = [
        _ranking_item(progress),
        _test_run_item(test_result),
        _model_item(db),
        *_feed_items(db),
        _email_item(),
    ]
    items = [item for item in candidates if item is not None]

    # Two stable passes rather than one composite key, because the two criteria sort in
    # opposite directions: newest first within a band, bands ascending. Items with no
    # timestamp (a config warning is a standing condition, not an event) keep their relative
    # order at the end of the recency pass.
    items.sort(key=lambda i: i.at or "", reverse=True)
    items.sort(key=_band)

    running = any(i.progress is not None for i in items)
    return SystemNotificationsOut(
        items=items,
        error_count=sum(1 for i in items if i.level == "error"),
        warning_count=sum(1 for i in items if i.level == "warning"),
        running=running,
    )
