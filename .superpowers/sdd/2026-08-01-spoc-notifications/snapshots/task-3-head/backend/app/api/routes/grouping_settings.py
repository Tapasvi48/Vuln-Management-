from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.grouping.pipeline import rebuild_all_groups
from app.prioritization.pipeline import prioritize_dedup_keys
from app.schemas.grouping_settings import (
    DedupFieldsOut,
    DedupFieldsUpdate,
    NodeTypeCriticalityOut,
    NodeTypeCriticalityUpdate,
    PrioritizationTiersOut,
    RebuildGroupsResult,
)
from app.settings_store import (
    get_dedup_fields,
    get_node_type_criticality,
    get_prioritization_tiers,
    get_valid_dedup_fields,
    set_dedup_fields,
    set_node_type_criticality,
    set_prioritization_tiers,
)

router = APIRouter(prefix="/api/settings", tags=["settings"])


@router.get("/dedup-fields", response_model=DedupFieldsOut)
def get_dedup_fields_setting(db: Session = Depends(get_db)) -> DedupFieldsOut:
    return DedupFieldsOut(dedup_fields=get_dedup_fields(db))


@router.put("/dedup-fields", response_model=DedupFieldsOut)
def update_dedup_fields_setting(
    payload: DedupFieldsUpdate, db: Session = Depends(get_db)
) -> DedupFieldsOut:
    invalid = set(payload.dedup_fields) - get_valid_dedup_fields(db)
    if invalid:
        raise HTTPException(
            status_code=400, detail=f"Unknown dedup field(s): {sorted(invalid)}"
        )
    set_dedup_fields(db, payload.dedup_fields)
    return DedupFieldsOut(dedup_fields=get_dedup_fields(db))


@router.post("/dedup-fields/rebuild", response_model=RebuildGroupsResult)
def rebuild_groups(db: Session = Depends(get_db)) -> RebuildGroupsResult:
    """Rebuilds every LOB's VulnerabilityGroups against the current dedup_fields setting.

    Synchronous and platform-wide: an explicit admin action (button click), not something
    triggered implicitly, since it discards manual status/solution_status edits on every
    existing group. See app/grouping/pipeline.py::rebuild_all_groups.
    """
    touched = rebuild_all_groups(db)
    if touched:
        prioritize_dedup_keys(db, touched)
    return RebuildGroupsResult(touched_dedup_keys=len(touched))


@router.get("/prioritization-tiers", response_model=PrioritizationTiersOut)
def get_prioritization_tiers_setting(db: Session = Depends(get_db)) -> PrioritizationTiersOut:
    return PrioritizationTiersOut(**get_prioritization_tiers(db))


@router.put("/prioritization-tiers", response_model=PrioritizationTiersOut)
def update_prioritization_tiers_setting(
    payload: PrioritizationTiersOut, db: Session = Depends(get_db)
) -> PrioritizationTiersOut:
    set_prioritization_tiers(
        db, {"sop": payload.sop, "public_exploit": payload.public_exploit, "ai_reasoning": payload.ai_reasoning}
    )
    return PrioritizationTiersOut(**get_prioritization_tiers(db))


@router.get("/node-type-criticality", response_model=NodeTypeCriticalityOut)
def get_node_type_criticality_setting(db: Session = Depends(get_db)) -> NodeTypeCriticalityOut:
    return NodeTypeCriticalityOut(weights=get_node_type_criticality(db))


@router.put("/node-type-criticality", response_model=NodeTypeCriticalityOut)
def update_node_type_criticality_setting(
    payload: NodeTypeCriticalityUpdate, db: Session = Depends(get_db)
) -> NodeTypeCriticalityOut:
    invalid = [w for w in payload.weights.values() if not (1 <= w <= 10)]
    if invalid:
        raise HTTPException(status_code=400, detail="Criticality weights must be 1-10")
    set_node_type_criticality(db, payload.weights)
    return NodeTypeCriticalityOut(weights=get_node_type_criticality(db))
