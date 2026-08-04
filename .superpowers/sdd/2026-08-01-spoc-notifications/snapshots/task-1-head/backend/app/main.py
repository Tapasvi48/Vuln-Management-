import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import (
    ai_settings,
    dashboard,
    exploit_settings,
    findings,
    grouping_settings,
    hosts,
    inventory,
    lobs,
    scans,
    scoring_weights,
    sop_rules,
    templates,
    vulnerability_groups,
)
from app.db.session import SessionLocal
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
            reprio.update({"status": "failed", "finished_at": now})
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
    yield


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
app.include_router(scoring_weights.router)


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
