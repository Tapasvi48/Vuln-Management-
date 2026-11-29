"""CrowdStrike Falcon integration: credentials, connection test, sync into the local
crowdstrike_cve table, CSV import, and a read view of what is held.

Same SECURITY CONTRACT as routes/exploit_settings.py: the client ID and secret are write-only
here. Nothing returned or logged by this module contains either, and failure text comes from
crowdstrike_client._safe_error, which is built from status codes rather than requests.
"""

import logging
import threading

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.api.routes.exploit_settings import _key_status
from app.db.session import SessionLocal
from app.models.threat_intel import CrowdStrikeCve
from app.prioritization import crowdstrike_client as cs
from app.schemas.crowdstrike import (
    CrowdStrikeCveListOut,
    CrowdStrikeCveOut,
    CrowdStrikeSettingsOut,
    CrowdStrikeSettingsUpdate,
    CrowdStrikeStatusOut,
    CrowdStrikeSyncIn,
)
from app.schemas.exploit_settings import ExploitTestOut
from app.settings_store import (
    DEFAULT_TELECOM_ACTORS,
    clear_secret,
    get_crowdstrike_settings,
    get_crowdstrike_sync_state,
    get_secret,
    set_crowdstrike_settings,
    set_secret,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/crowdstrike", tags=["crowdstrike"])

_MAX_IMPORT_BYTES = 200 * 1024 * 1024


def _settings_out(db: Session) -> CrowdStrikeSettingsOut:
    cfg = get_crowdstrike_settings(db)
    return CrowdStrikeSettingsOut(
        api_base=cfg["api_base"],
        client_id=_key_status(db, "crowdstrike_client_id"),
        client_secret=_key_status(db, "crowdstrike_client_secret"),
        use_intel_api=cfg["use_intel_api"],
        telecom_actors=cfg["telecom_actors"],
        default_telecom_actors=list(DEFAULT_TELECOM_ACTORS),
    )


def _configured(db: Session) -> bool:
    return bool(
        get_secret(db, "crowdstrike_client_id") and get_secret(db, "crowdstrike_client_secret")
    )


@router.get("/settings", response_model=CrowdStrikeSettingsOut)
def get_settings(db: Session = Depends(get_db)) -> CrowdStrikeSettingsOut:
    return _settings_out(db)


@router.put("/settings", response_model=CrowdStrikeSettingsOut)
def update_settings(
    payload: CrowdStrikeSettingsUpdate, db: Session = Depends(get_db)
) -> CrowdStrikeSettingsOut:
    if payload.api_base is not None and payload.api_base.strip():
        if not payload.api_base.strip().lower().startswith("https://"):
            raise HTTPException(status_code=400, detail="API base URL must start with https://")
    if payload.clear_credentials:
        clear_secret(db, "crowdstrike_client_id")
        clear_secret(db, "crowdstrike_client_secret")
    if payload.client_id and payload.client_id.strip():
        set_secret(db, "crowdstrike_client_id", payload.client_id)
    if payload.client_secret and payload.client_secret.strip():
        set_secret(db, "crowdstrike_client_secret", payload.client_secret)
    set_crowdstrike_settings(db, payload.model_dump(exclude_unset=True))
    return _settings_out(db)


@router.post("/test", response_model=ExploitTestOut)
def test_crowdstrike(db: Session = Depends(get_db)) -> ExploitTestOut:
    ok, detail = cs.check_connection(db)
    return ExploitTestOut(ok=ok, detail=detail)


def _status_out(db: Session) -> CrowdStrikeStatusOut:
    by_exprt = {rating: 0 for rating in cs.EXPRT_RATINGS}
    by_exprt["UNRATED"] = 0
    for rating, n in (
        db.query(CrowdStrikeCve.exprt_rating, func.count())
        .group_by(CrowdStrikeCve.exprt_rating)
        .all()
    ):
        by_exprt[rating if rating in by_exprt else "UNRATED"] += n

    def count(*criteria) -> int:
        return db.query(func.count()).select_from(CrowdStrikeCve).filter(*criteria).scalar() or 0

    watchlist = get_crowdstrike_settings(db)["telecom_actors"]
    actor_rows = (
        db.query(CrowdStrikeCve.actors)
        .filter(func.jsonb_array_length(CrowdStrikeCve.actors) > 0)
        .all()
    )
    telecom_actor_cves = sum(
        1 for (actors,) in actor_rows if cs.telecom_actors_in(actors or [], watchlist)
    )

    wanted = cs.scan_cves(db)
    covered = 0
    if wanted:
        covered = (
            db.query(func.count())
            .select_from(CrowdStrikeCve)
            .filter(CrowdStrikeCve.cve_id.in_(wanted))
            .scalar()
            or 0
        )
    newest = db.query(func.max(CrowdStrikeCve.synced_at)).scalar()
    return CrowdStrikeStatusOut(
        configured=_configured(db),
        sync=get_crowdstrike_sync_state(db),
        total_cves=sum(by_exprt.values()),
        by_exprt=by_exprt,
        actively_used=count(CrowdStrikeCve.exploit_status >= cs.EXPLOIT_ACTIVELY_USED),
        cisa_kev=count(CrowdStrikeCve.is_cisa_kev.is_(True)),
        with_actors=len(actor_rows),
        telecom_actor_cves=telecom_actor_cves,
        last_synced_at=newest.isoformat() if newest else None,
        scan_cves=len(wanted),
        scan_cves_covered=covered,
    )


@router.get("/status", response_model=CrowdStrikeStatusOut)
def get_status(db: Session = Depends(get_db)) -> CrowdStrikeStatusOut:
    return _status_out(db)


def _run_sync(full: bool) -> None:
    db = SessionLocal()
    try:
        cs.sync(db, full=full)
    except Exception:  # noqa: BLE001 - sync records its own failures; this is the last resort
        logger.exception("CrowdStrike sync thread crashed")
    finally:
        db.close()


@router.post("/sync", response_model=CrowdStrikeStatusOut, status_code=202)
def start_sync(
    payload: CrowdStrikeSyncIn, db: Session = Depends(get_db)
) -> CrowdStrikeStatusOut:
    """Starts a sync on a background thread and returns immediately; poll /status."""
    if not _configured(db):
        raise HTTPException(
            status_code=400, detail="Save a CrowdStrike API client ID and secret first."
        )
    state = get_crowdstrike_sync_state(db)
    if state and state.get("status") == "running":
        raise HTTPException(status_code=409, detail="A CrowdStrike sync is already running.")
    cs._set_state(db, status="running", started_at=None)
    threading.Thread(
        target=_run_sync, args=(payload.full or bool(payload.include_estate),),
        name="crowdstrike-sync", daemon=True
    ).start()
    return _status_out(db)


@router.post("/import", response_model=CrowdStrikeStatusOut)
async def import_export(
    file: UploadFile = File(...), db: Session = Depends(get_db)
) -> CrowdStrikeStatusOut:
    """Loads a Spotlight CSV export - the route for a tenant with no API client."""
    content = await file.read()
    if len(content) > _MAX_IMPORT_BYTES:
        raise HTTPException(status_code=413, detail="File is larger than 200 MB.")
    try:
        cs.import_csv(db, content, file.filename or "")
    except cs.CrowdStrikeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _status_out(db)


@router.get("/cves", response_model=CrowdStrikeCveListOut)
def list_cves(
    search: str = "",
    exprt: str = "",
    in_scans_only: bool = False,
    limit: int = 100,
    offset: int = 0,
    db: Session = Depends(get_db),
) -> CrowdStrikeCveListOut:
    """The local CrowdStrike knowledge base, most severe first."""
    limit = max(1, min(500, limit))
    query = db.query(CrowdStrikeCve)
    if search.strip():
        needle = f"%{search.strip()}%"
        query = query.filter(
            CrowdStrikeCve.cve_id.ilike(needle) | CrowdStrikeCve.description.ilike(needle)
        )
    if exprt.strip().upper() in cs.EXPRT_RATINGS:
        query = query.filter(CrowdStrikeCve.exprt_rating == exprt.strip().upper())
    wanted = set(cs.scan_cves(db))
    if in_scans_only:
        if not wanted:
            return CrowdStrikeCveListOut(total=0, items=[])
        query = query.filter(CrowdStrikeCve.cve_id.in_(wanted))
    total = query.count()
    rows = (
        query.order_by(
            CrowdStrikeCve.exploit_status.desc().nullslast(),
            CrowdStrikeCve.base_score.desc().nullslast(),
            CrowdStrikeCve.cve_id.desc(),
        )
        .offset(max(0, offset))
        .limit(limit)
        .all()
    )
    watchlist = get_crowdstrike_settings(db)["telecom_actors"]
    return CrowdStrikeCveListOut(
        total=total,
        items=[
            CrowdStrikeCveOut(
                cve_id=row.cve_id,
                exprt_rating=row.exprt_rating,
                exploit_status=row.exploit_status,
                exploit_status_label=cs.EXPLOIT_STATUS_LABELS.get(row.exploit_status),
                base_score=row.base_score,
                severity=row.severity,
                is_cisa_kev=bool(row.is_cisa_kev),
                actors=list(row.actors or []),
                telecom_actors=cs.telecom_actors_in(list(row.actors or []), watchlist),
                description=row.description,
                remediation=list(row.remediation or []),
                vendor_advisory=list(row.vendor_advisory or []),
                references=list(row.references or []),
                sensor_host_count=row.sensor_host_count or 0,
                source=row.source,
                synced_at=row.synced_at.isoformat() if row.synced_at else None,
                in_scans=row.cve_id in wanted,
            )
            for row in rows
        ],
    )
