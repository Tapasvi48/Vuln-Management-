import logging
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import (
    ai_settings,
    attack_surface,
    contact_types,
    contacts,
    dashboard,
    email_templates,
    exploit_settings,
    findings,
    grouping_settings,
    hosts,
    inventory,
    lobs,
    prioritization,
    remediation,
    sandbox,
    scans,
    scoring_weights,
    sop_rules,
    system,
    templates,
    ticket_status_options,
    vulnerability_groups,
)
from app.db.session import SessionLocal
from app.models.sandbox import SandboxBatch
from app.remediation.scheduler import start_scheduler, stop_scheduler
from app.sandbox import assess as sandbox_assess
from app.settings_store import (
    PRIORITIZATION_TEST_RESULT_KEY,
    REPRIORITIZE_PROGRESS_KEY,
    get_prioritization_test_result,
    get_reprioritize_progress,
    set_setting,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def _fail_interrupted_jobs() -> None:
    """Background jobs (test runs, global reprioritize) die silently when the process
    restarts, but their DB-tracked status would stay "running" forever - blocking new runs
    behind the one-at-a-time 409 guard and showing a progress bar that never moves. On
    startup, mark any such orphan as failed so the UI tells the truth and a new run can start."""
    db = SessionLocal()
    try:
        now = datetime.now(timezone.utc).isoformat()
        test = get_prioritization_test_result(db)
        if test is not None and test.get("status") == "running":
            test.update(
                {
                    "status": "failed",
                    "error": "Interrupted by a backend restart - start a new run. "
                    f"({test.get('done', 0)}/{test.get('total', 0)} scored buckets were already persisted.)",
                    "finished_at": now,
                }
            )
            set_setting(db, PRIORITIZATION_TEST_RESULT_KEY, test)
            logger.warning("Marked interrupted prioritization test run as failed")

        reprio = get_reprioritize_progress(db)
        if reprio is not None and reprio.get("status") == "running":
            # Same explanation the test-run branch above writes. Without it the notification
            # centre can only say "failed", which reads like a bug in scoring rather than
            # what it is - the process went away mid-run.
            reprio.update(
                {
                    "status": "failed",
                    "error": "Interrupted by a backend restart - start a new run. "
                    f"({reprio.get('done', 0)}/{reprio.get('total', 0)} groups were already scored "
                    "and keep their new priorities.)",
                    "finished_at": now,
                }
            )
            set_setting(db, REPRIORITIZE_PROGRESS_KEY, reprio)
            logger.warning("Marked interrupted reprioritize-all run as failed")
    except Exception:
        # Never block startup on cleanup - worst case the stale status stays visible.
        logger.exception("Startup cleanup of interrupted jobs failed")
    finally:
        db.close()


_INTERRUPTED_SANDBOX_STATUSES = ("enriching", "prioritizing", "running")


def _find_interrupted_sandbox_batches(db) -> list[SandboxBatch]:
    """Batches whose phase thread died with the worker (uvicorn --reload kills background
    threads on file save), stranding them at a running status with no worker to finish them."""
    return (
        db.query(SandboxBatch)
        .filter(SandboxBatch.status.in_(_INTERRUPTED_SANDBOX_STATUSES))
        .all()
    )


def _resume_interrupted_sandbox_batches() -> None:
    """Restart the phase for any orphaned sandbox batch found at startup so it finishes
    instead of hanging in the UI. The phases are idempotent (enrich re-resolves/re-fetches,
    prioritize re-scores), so a resumed run just overwrites the partially-persisted rows."""
    db = SessionLocal()
    try:
        stuck = _find_interrupted_sandbox_batches(db)
    except Exception:
        logger.exception("Sandbox orphan scan failed")
        return
    finally:
        db.close()
    phase_for = {
        "enriching": sandbox_assess.enrich_batch,
        "prioritizing": sandbox_assess.prioritize_batch,
        "running": sandbox_assess.assess_batch,
    }
    for batch in stuck:
        logger.warning(
            "Resuming sandbox batch %s interrupted at status=%s", batch.id, batch.status
        )
        threading.Thread(
            target=_run_sandbox_phase, args=(batch.id, phase_for[batch.status]), daemon=True
        ).start()


def _run_sandbox_phase(batch_id, phase) -> None:
    session = SessionLocal()
    try:
        phase(session, batch_id)
    except Exception:  # noqa: BLE001 - background thread, must not raise
        logger.exception("Resumed sandbox phase failed for batch %r", batch_id)
    finally:
        session.close()


@asynccontextmanager
async def lifespan(_: FastAPI):
    _fail_interrupted_jobs()
    _resume_interrupted_sandbox_batches()
    start_scheduler()
    try:
        yield
    finally:
        stop_scheduler()


app = FastAPI(title="Vulnerability Management Platform", version="0.1.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(scans.router)
app.include_router(findings.router)
app.include_router(templates.router)
app.include_router(sop_rules.router)
app.include_router(vulnerability_groups.router)
app.include_router(dashboard.router)
app.include_router(lobs.router)
app.include_router(inventory.router)
app.include_router(ai_settings.router)
app.include_router(grouping_settings.router)
app.include_router(exploit_settings.router)
app.include_router(hosts.router)
app.include_router(attack_surface.router)
app.include_router(scoring_weights.router)
app.include_router(contacts.router)
app.include_router(contact_types.router)
app.include_router(email_templates.router)
app.include_router(system.router)
app.include_router(prioritization.router)
app.include_router(remediation.router)
app.include_router(ticket_status_options.router)
app.include_router(sandbox.router)


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
