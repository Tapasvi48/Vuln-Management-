import logging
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
from app.remediation.scheduler import start_scheduler, stop_scheduler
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


@asynccontextmanager
async def lifespan(_: FastAPI):
    _fail_interrupted_jobs()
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
