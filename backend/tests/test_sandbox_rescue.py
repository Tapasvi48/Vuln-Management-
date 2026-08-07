"""Startup rescue of sandbox batches orphaned by worker restarts.

The recurring "stuck in enriching" symptom was caused by uvicorn --reload killing the
background enrich thread on file save while leaving the batch status at a running value with
no worker left to finish it. On startup the app re-runs the phase for any such batch; these
tests cover the selection logic (which statuses count as orphaned).
"""

from app.main import _find_interrupted_sandbox_batches
from app.models.sandbox import SandboxBatch


def test_finds_only_running_status_batches(db):
    for name, status in (
        ("stuck-enriching", "enriching"),
        ("stuck-prioritizing", "prioritizing"),
        ("stuck-legacy", "running"),
        ("finished", "done"),
        ("ready", "ready"),
        ("failed", "failed"),
        ("never-started", "uploaded"),
    ):
        db.add(SandboxBatch(name=name, total=1, status=status))
    db.commit()

    found = {b.name for b in _find_interrupted_sandbox_batches(db)}
    assert found == {"stuck-enriching", "stuck-prioritizing", "stuck-legacy"}


def test_empty_when_nothing_interrupted(db):
    db.add(SandboxBatch(name="done", total=1, status="done"))
    db.commit()
    assert _find_interrupted_sandbox_batches(db) == []
