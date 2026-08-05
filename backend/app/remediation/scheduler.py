"""Two background loops for the email channel: poll the reply mailbox and sweep overdue
tickets. Plain threading, no new dependency. No-op unless the email channel is active; each
loop owns its DB session and never lets one bad iteration kill the loop."""

import logging
import threading

from app.config import settings
from app.db.session import SessionLocal
from app.remediation.ingest import run_ingest
from app.remediation.mailbox import get_mailbox_reader
from app.remediation.reminders import sweep_reminders

logger = logging.getLogger(__name__)
_stop = threading.Event()
_threads: list[threading.Thread] = []


def _loop(interval: int, work) -> None:
    while not _stop.wait(interval):
        db = SessionLocal()
        try:
            work(db)
        except Exception:  # noqa: BLE001
            logger.exception("Remediation background task failed")
        finally:
            db.close()


def start_scheduler() -> None:
    if settings.remediation_channel != "email":
        logger.info("Remediation scheduler disabled (channel=%s)", settings.remediation_channel)
        return
    _stop.clear()
    specs = [
        (settings.remediation_ingest_interval_seconds, lambda db: run_ingest(db, get_mailbox_reader())),
        (settings.remediation_sweep_interval_seconds, lambda db: sweep_reminders(db)),
    ]
    for interval, work in specs:
        thread = threading.Thread(target=_loop, args=(interval, work), daemon=True)
        _threads.append(thread)
        thread.start()
    logger.info("Remediation scheduler started (%d loops)", len(_threads))


def stop_scheduler() -> None:
    _stop.set()
    _threads.clear()
