"""Telecom intel (campaign CVE watchlist + weak-configuration patterns) and compensating
controls - the two pieces of prioritization context an analyst maintains by hand."""

import uuid
from datetime import date

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.host_asset import HostAsset
from app.models.line_of_business import LineOfBusiness
from app.models.risk_context import CompensatingControl, TelecomIntelEntry
from app.models.vulnerability_group import VulnerabilityGroup
from app.prioritization import controls as controls_mod
from app.prioritization import telecom_intel
from app.prioritization.telecom_catalog import TelecomCatalog
from app.schemas.risk_context import (
    ControlIn,
    ControlOptionsOut,
    ControlOut,
    ControlScope,
    TelecomIntelIn,
    TelecomIntelListOut,
    TelecomIntelOut,
    WeaknessPatternOut,
)
from app.settings_store import get_telecom_profile

router = APIRouter(prefix="/api", tags=["risk-context"])


# --- telecom intel -----------------------------------------------------------


@router.get("/telecom-intel", response_model=TelecomIntelListOut)
def list_telecom_intel(db: Session = Depends(get_db)) -> TelecomIntelListOut:
    telecom_intel.ensure_seeded(db)
    groups = db.query(VulnerabilityGroup.cve_list, VulnerabilityGroup.vulnerability_name).all()
    cve_counts: dict[str, int] = {}
    for cve_list, _name in groups:
        for cve in {c.upper() for c in (cve_list or [])}:
            cve_counts[cve] = cve_counts.get(cve, 0) + 1
    entries = db.query(TelecomIntelEntry).order_by(TelecomIntelEntry.cve_id.desc()).all()
    return TelecomIntelListOut(
        entries=[
            TelecomIntelOut.model_validate(e).model_copy(
                update={"affected_vulnerabilities": cve_counts.get(e.cve_id, 0)}
            )
            for e in entries
        ],
        patterns=[
            WeaknessPatternOut(
                id=p.id,
                label=p.label,
                why=p.why,
                affected_vulnerabilities=sum(1 for _c, name in groups if p.regex.search(name or "")),
            )
            for p in telecom_intel.WEAKNESS_PATTERNS
        ],
    )


@router.put("/telecom-intel", response_model=TelecomIntelOut)
def upsert_telecom_intel(payload: TelecomIntelIn, db: Session = Depends(get_db)) -> TelecomIntelOut:
    cve_id = payload.cve_id.strip().upper()
    if not telecom_intel._CVE_RE.fullmatch(cve_id):
        raise HTTPException(status_code=400, detail="Not a CVE identifier (expected CVE-YYYY-NNNN).")
    entry = db.get(TelecomIntelEntry, cve_id)
    if entry is None:
        entry = TelecomIntelEntry(cve_id=cve_id, origin="manual")
        db.add(entry)
    for key in ("campaign", "source", "url", "note"):
        setattr(entry, key, (getattr(payload, key) or "").strip() or None)
    entry.is_active = payload.is_active
    db.commit()
    db.refresh(entry)
    return TelecomIntelOut.model_validate(entry)


@router.delete("/telecom-intel/{cve_id}", status_code=204)
def delete_telecom_intel(cve_id: str, db: Session = Depends(get_db)) -> None:
    entry = db.get(TelecomIntelEntry, cve_id.strip().upper())
    if entry is None:
        raise HTTPException(status_code=404, detail="Not found")
    if entry.origin == "seed":
        # Deleting a seed row would only make ensure_seeded put it back; switching it off
        # is what "remove" means for those.
        entry.is_active = False
    else:
        db.delete(entry)
    db.commit()


@router.post("/telecom-intel/import", response_model=TelecomIntelListOut)
async def import_telecom_intel(
    file: UploadFile = File(...), db: Session = Depends(get_db)
) -> TelecomIntelListOut:
    try:
        telecom_intel.import_csv(db, await file.read())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return list_telecom_intel(db)


# --- compensating controls ---------------------------------------------------


def _facts_for_groups(db: Session) -> list[controls_mod.FindingFacts]:
    return [
        controls_mod.FindingFacts(
            node_types={g.node_type} if g.node_type else set(),
            lobs={g.lob} if g.lob else set(),
            cves=set(g.cve_list or []),
            plugin_ids=set(),
            vulnerability_name=g.vulnerability_name,
        )
        for g in db.query(VulnerabilityGroup).all()
    ]


def _control_out(
    control: CompensatingControl, facts: list[controls_mod.FindingFacts], catalog: TelecomCatalog
) -> ControlOut:
    scope = controls_mod.normalize_scope(control.scope)
    # Plugin-id scoping needs the raw findings, which this count does not load; such a
    # control's count reflects its other scope fields only.
    countable = {k: v for k, v in scope.items() if k != "plugin_ids"}
    return ControlOut(
        id=control.id,
        name=control.name,
        description=control.description,
        reduction_pct=control.reduction_pct,
        scope=ControlScope(**scope),
        is_active=control.is_active,
        review_by=control.review_by,
        expired=bool(control.review_by and control.review_by < date.today()),
        covered_vulnerabilities=sum(
            1 for f in facts if controls_mod.control_matches(countable, f, catalog)
        ),
    )


@router.get("/compensating-controls", response_model=list[ControlOut])
def list_controls(db: Session = Depends(get_db)) -> list[ControlOut]:
    facts = _facts_for_groups(db)
    catalog = TelecomCatalog(get_telecom_profile(db))
    return [
        _control_out(c, facts, catalog)
        for c in db.query(CompensatingControl).order_by(CompensatingControl.name).all()
    ]


@router.get("/compensating-controls/options", response_model=ControlOptionsOut)
def control_options(db: Session = Depends(get_db)) -> ControlOptionsOut:
    node_types = sorted(
        {r[0] for r in db.query(HostAsset.node_type).distinct().all() if r[0]}
        | {r[0] for r in db.query(VulnerabilityGroup.node_type).distinct().all() if r[0]}
    )
    lobs = sorted({r[0] for r in db.query(LineOfBusiness.name).all() if r[0]})
    return ControlOptionsOut(node_types=node_types, lobs=lobs)


def _apply(control: CompensatingControl, payload: ControlIn) -> None:
    scope = controls_mod.normalize_scope(payload.scope.model_dump())
    if not scope:
        raise HTTPException(
            status_code=400,
            detail="Say what the control covers: at least one node type, LOB, CVE, plugin ID or name.",
        )
    control.name = payload.name.strip()
    control.description = (payload.description or "").strip() or None
    control.reduction_pct = payload.reduction_pct
    control.scope = scope
    control.is_active = payload.is_active
    control.review_by = payload.review_by


@router.post("/compensating-controls", response_model=ControlOut, status_code=201)
def create_control(payload: ControlIn, db: Session = Depends(get_db)) -> ControlOut:
    control = CompensatingControl()
    _apply(control, payload)
    db.add(control)
    db.commit()
    db.refresh(control)
    return _control_out(control, _facts_for_groups(db), TelecomCatalog(get_telecom_profile(db)))


@router.put("/compensating-controls/{control_id}", response_model=ControlOut)
def update_control(
    control_id: uuid.UUID, payload: ControlIn, db: Session = Depends(get_db)
) -> ControlOut:
    control = db.get(CompensatingControl, control_id)
    if control is None:
        raise HTTPException(status_code=404, detail="Not found")
    _apply(control, payload)
    db.commit()
    db.refresh(control)
    return _control_out(control, _facts_for_groups(db), TelecomCatalog(get_telecom_profile(db)))


@router.delete("/compensating-controls/{control_id}", status_code=204)
def delete_control(control_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    control = db.get(CompensatingControl, control_id)
    if control is None:
        raise HTTPException(status_code=404, detail="Not found")
    db.delete(control)
    db.commit()
