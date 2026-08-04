from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.grouping.pipeline import rebuild_all_groups
from app.models.host_asset import HostAsset
from app.models.template import VulnFieldDefinition
from app.prioritization.pipeline import prioritize_dedup_keys
from app.schemas.grouping_settings import (
    CriticalityFieldValues,
    CriticalityRuleValue,
    CriticalityRulesOut,
    CriticalityRulesUpdate,
    CriticalityValuesOut,
    DedupFieldsOut,
    DedupFieldsUpdate,
    PrioritizationTiersOut,
    RebuildGroupsResult,
)
from app.settings_store import (
    get_criticality_rules,
    get_dedup_fields,
    get_prioritization_tiers,
    get_valid_dedup_fields,
    set_criticality_rules,
    set_dedup_fields,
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


@router.get("/node-criticality", response_model=CriticalityRulesOut)
def get_node_criticality_setting(db: Session = Depends(get_db)) -> CriticalityRulesOut:
    return CriticalityRulesOut(rules=get_criticality_rules(db))


@router.put("/node-criticality", response_model=CriticalityRulesOut)
def update_node_criticality_setting(
    payload: CriticalityRulesUpdate, db: Session = Depends(get_db)
) -> CriticalityRulesOut:
    for field, weights in payload.rules.items():
        invalid = [w for w in weights.values() if not (1 <= w <= 10)]
        if invalid:
            raise HTTPException(status_code=400, detail="Criticality weights must be 1-10")
    set_criticality_rules(db, payload.rules)
    return CriticalityRulesOut(rules=get_criticality_rules(db))


@router.get("/node-criticality/values", response_model=CriticalityValuesOut)
def node_criticality_values(db: Session = Depends(get_db)) -> CriticalityValuesOut:
    """Every matchable inventory value with the host count behind it - the left-panel list
    for the Node criticality page. Values come from the estate itself: node_type plus each
    inventory template field key present in host_asset.custom_fields (OEM, MSP, ...)."""
    rules = get_criticality_rules(db)

    labels: dict[str, str] = {}
    sort: dict[str, int] = {}
    for field in db.query(VulnFieldDefinition).all():
        labels[field.field_key] = field.label
        sort[field.field_key] = field.sort_order

    counts: dict[str, dict[str, int]] = {"node_type": {}}
    for value, n in (
        db.query(HostAsset.node_type, func.count())
        .filter(HostAsset.node_type.isnot(None), HostAsset.node_type != "")
        .group_by(HostAsset.node_type)
        .all()
    ):
        counts["node_type"][value] = n

    rows = db.execute(
        text(
            "SELECT key, value #>> '{}' AS value, count(*) AS n FROM host_asset h, "
            "jsonb_each(h.custom_fields) AS kv(key, value) "
            "WHERE jsonb_typeof(value) = 'string' AND value #>> '{}' <> '' "
            "GROUP BY key, value"
        )
    ).all()
    for field_key, value, n in rows:
        counts.setdefault(field_key, {})[value] = n

    def field_weight(field_key: str, value: str) -> int | None:
        return rules.get(field_key, {}).get(value)

    fields: list[CriticalityFieldValues] = []
    for field_key in sorted(counts):
        values = sorted(
            counts[field_key],
            key=lambda v: (-counts[field_key][v], v),
        )
        fields.append(
            CriticalityFieldValues(
                field_key=field_key,
                label=labels.get(field_key, field_key),
                values=[
                    CriticalityRuleValue(
                        value=value,
                        host_count=counts[field_key][value],
                        weight=field_weight(field_key, value),
                    )
                    for value in values
                ],
            )
        )
    # node_type first (it is the historical primary key), then template order, then the rest.
    fields.sort(key=lambda f: (0 if f.field_key == "node_type" else 1, sort.get(f.field_key, 1 << 30), f.label.lower()))
    return CriticalityValuesOut(fields=fields)
