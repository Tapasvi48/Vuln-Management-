import logging
import threading
import uuid

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy import String
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.db.session import SessionLocal
from app.models.sandbox import SandboxBatch, SandboxVuln
from app.sandbox import assess as _assess
from app.sandbox.csv_parser import SandboxCsvError, parse_sandbox_csv
from app.schemas.sandbox import BatchStatusOut, SandboxBatchOut, SandboxVulnOut

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/sandbox", tags=["sandbox"])

_BUCKET_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _coerce_row(row: dict[str, str | None]) -> dict[str, str | None]:
    """Fit raw CSV strings to the SandboxVuln column widths before insert.

    Reporter fields are free text and routinely exceed a fixed VARCHAR length; storing them
    verbatim made db.commit() raise StringDataRightTruncation (a 500) - and that 500 carries no
    CORS header, so the browser reported it as a CORS block. Column lengths come from the model
    so this can't drift from the schema. Truncation is by Unicode codepoint, matching the
    character count Postgres applies to VARCHAR(n).
    """
    columns = SandboxVuln.__table__.columns
    coerced = dict(row)
    for key, value in row.items():
        col = columns.get(key)
        if isinstance(value, str) and col is not None and isinstance(col.type, String):
            limit = col.type.length
            if limit and len(value) > limit:
                coerced[key] = value[:limit]
    return coerced


@router.post("/upload", response_model=SandboxBatchOut, status_code=201)
async def upload_sandbox_csv(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> SandboxBatchOut:
    contents = await file.read()
    text = contents.decode("utf-8", errors="replace")
    try:
        rows = parse_sandbox_csv(text)
    except SandboxCsvError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    batch = SandboxBatch(name=file.filename or "upload.csv", total=len(rows), status="enriching")
    db.add(batch)
    db.flush()

    for row in rows:
        db.add(SandboxVuln(batch_id=batch.id, **_coerce_row(row)))

    db.commit()
    db.refresh(batch)

    # Auto-fetch CVE + exploit/feed signals in the background on upload; the user can inspect
    # the fetched CVE list / EPSS / KEV before choosing to prioritize. The thread is a no-op
    # for route tests (see tests/conftest._sandbox_no_background).
    threading.Thread(target=_run_enrich, args=(batch.id,), daemon=True).start()
    return SandboxBatchOut.model_validate(batch)


def _run_enrich(batch_id: uuid.UUID) -> None:
    session = SessionLocal()
    try:
        _assess.enrich_batch(session, batch_id)
    except Exception:  # noqa: BLE001 - background thread, must not raise
        logger.exception("Background enrichment failed for sandbox batch %r", batch_id)
    finally:
        session.close()


_RUNNING_STATUSES = {"enriching", "prioritizing", "running"}


@router.post("/{batch_id}/prioritize", status_code=202)
def start_prioritize(batch_id: uuid.UUID, db: Session = Depends(get_db)) -> dict[str, str]:
    """Phase two trigger: run AI prioritization once feeds have been fetched (batch status
    "ready"). Re-issuing while a phase is in flight returns 409."""
    batch = db.get(SandboxBatch, batch_id)
    if batch is None:
        raise HTTPException(status_code=404, detail="Sandbox batch not found")
    if batch.status in _RUNNING_STATUSES:
        raise HTTPException(status_code=409, detail=f"Assessment already in progress (status={batch.status})")

    batch.status = "prioritizing"
    db.commit()
    threading.Thread(target=_run_prioritize, args=(batch_id,), daemon=True).start()
    return {"status": "started"}


def _run_prioritize(batch_id: uuid.UUID) -> None:
    session = SessionLocal()
    try:
        _assess.prioritize_batch(session, batch_id)
    except Exception:  # noqa: BLE001 - background thread, must not raise
        logger.exception("Background prioritization failed for sandbox batch %r", batch_id)
    finally:
        session.close()


@router.get("/{batch_id}/status", response_model=BatchStatusOut)
def get_status(batch_id: uuid.UUID, db: Session = Depends(get_db)) -> BatchStatusOut:
    batch = db.get(SandboxBatch, batch_id)
    if batch is None:
        raise HTTPException(status_code=404, detail="Sandbox batch not found")
    return BatchStatusOut.model_validate(batch)


@router.get("/{batch_id}/results", response_model=list[SandboxVulnOut])
def get_results(batch_id: uuid.UUID, db: Session = Depends(get_db)) -> list[SandboxVulnOut]:
    rows = db.query(SandboxVuln).filter(SandboxVuln.batch_id == batch_id).all()
    rows = sorted(rows, key=lambda v: (_BUCKET_ORDER.get(v.priority_bucket, 4), -(v.risk_score or 0.0)))
    return [SandboxVulnOut.model_validate(v) for v in rows]


@router.get("/batches", response_model=list[SandboxBatchOut])
def list_batches(db: Session = Depends(get_db)) -> list[SandboxBatchOut]:
    batches = db.query(SandboxBatch).order_by(SandboxBatch.created_at.desc()).all()
    return [SandboxBatchOut.model_validate(b) for b in batches]


@router.delete("/{batch_id}", status_code=204)
def delete_batch(batch_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    batch = db.get(SandboxBatch, batch_id)
    if batch is None:
        raise HTTPException(status_code=404, detail="Sandbox batch not found")
    db.delete(batch)
    db.commit()
