from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.grouping.pipeline import rebuild_all_groups
from app.models.host_asset import HostAsset
from app.models.template import VulnFieldDefinition
from app.prioritization.pipeline import DEFAULT_NODE_CRITICALITY, prioritize_dedup_keys
from app.prioritization.telecom_catalog import (
    DEFAULT_FACTOR_WEIGHTS,
    DEFAULT_PEAK_SHARE,
    FACTOR_HELP,
    FACTOR_KEYS,
    FACTOR_LABELS,
    TelecomCatalog,
)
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
    TelecomEntryOut,
    TelecomFactorOut,
    TelecomInventoryRow,
    TelecomSuggestion,
    TelecomMatchedValue,
    TelecomProfileOut,
    TelecomProfileUpdate,
    TelecomResolveOut,
)
from app.settings_store import (
    get_criticality_rules,
    get_dedup_fields,
    get_prioritization_tiers,
    get_telecom_profile,
    get_valid_dedup_fields,
    set_criticality_rules,
    set_dedup_fields,
    set_prioritization_tiers,
    set_telecom_profile,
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

    catalog = TelecomCatalog(get_telecom_profile(db))

    def catalog_match(field_key: str, value: str):
        if field_key != "node_type" or not catalog.enabled:
            return None
        return catalog.match(value)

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
                        catalog_weight=(entry.criticality if entry else None),
                        catalog_entry=(entry.name if entry else None),
                    )
                    for value in values
                    for entry in [catalog_match(field_key, value)]
                ],
            )
        )
    # node_type first (it is the historical primary key), then template order, then the rest.
    fields.sort(key=lambda f: (0 if f.field_key == "node_type" else 1, sort.get(f.field_key, 1 << 30), f.label.lower()))
    return CriticalityValuesOut(fields=fields)


_TELECOM_FORMULA = (
    "criticality = round(1 + 9 x ((1 - peak share) x weighted average of the five ratings "
    "+ peak share x highest rating)), ratings rescaled from 1-5 to 0-1"
)


def _telecom_profile_out(db: Session) -> TelecomProfileOut:
    profile = get_telecom_profile(db)
    catalog = TelecomCatalog(profile)
    node_type_rules = get_criticality_rules(db).get("node_type", {})

    counts = {
        value: n
        for value, n in db.query(HostAsset.node_type, func.count())
        .filter(HostAsset.node_type.isnot(None), HostAsset.node_type != "")
        .group_by(HostAsset.node_type)
        .all()
    }
    matched: dict[str, list[TelecomMatchedValue]] = {}
    unmatched: list[TelecomMatchedValue] = []
    inventory: list[TelecomInventoryRow] = []
    for value in sorted(counts, key=lambda v: (-counts[v], v)):
        manual = catalog.manual_match(value)
        found = catalog.match(value) if catalog.enabled else None
        rule = node_type_rules.get(value)
        inventory.append(
            TelecomInventoryRow(
                value=value,
                host_count=counts[value],
                match="manual" if manual else ("auto" if found else "none"),
                entry_id=found.id if found else None,
                entry_name=found.name if found else None,
                catalog_criticality=found.criticality if found else None,
                rule_weight=rule,
                effective_criticality=(
                    rule if rule is not None
                    else (found.criticality if found else DEFAULT_NODE_CRITICALITY)
                ),
                suggestions=[
                    TelecomSuggestion(id=e.id, name=e.name, criticality=e.criticality)
                    for e in (catalog.suggest(value) if not found else [])
                ],
            )
        )
        row = TelecomMatchedValue(
            value=value, host_count=counts[value], overridden_by_rule=value in node_type_rules
        )
        entry = catalog.match(value)
        if entry is None:
            unmatched.append(row)
        else:
            matched.setdefault(entry.id, []).append(row)

    # Unmatched first: that is the work to do. Then by host count.
    inventory.sort(key=lambda r: (r.match != "none", -r.host_count, r.value.lower()))
    return TelecomProfileOut(
        enabled=catalog.enabled,
        inventory=inventory,
        factors=[
            TelecomFactorOut(
                key=key,
                label=FACTOR_LABELS[key],
                help=FACTOR_HELP[key],
                weight=catalog.factor_weights[key],
                default_weight=DEFAULT_FACTOR_WEIGHTS[key],
            )
            for key in FACTOR_KEYS
        ],
        entries=[
            TelecomEntryOut(
                id=e.id,
                name=e.name,
                domain=e.domain,
                aliases=e.aliases,
                factors=e.factors,
                default_factors=e.default_factors,
                rationale=e.rationale,
                criticality=e.criticality,
                builtin=e.builtin,
                overridden=e.overridden,
                matched_values=matched.get(e.id, []),
            )
            for e in catalog.entries
        ],
        unmatched_values=unmatched,
        default_weight=DEFAULT_NODE_CRITICALITY,
        peak_share=catalog.peak_share,
        default_peak_share=DEFAULT_PEAK_SHARE,
        formula=_TELECOM_FORMULA,
    )


@router.get("/telecom-criticality", response_model=TelecomProfileOut)
def get_telecom_criticality(db: Session = Depends(get_db)) -> TelecomProfileOut:
    """The telecom node catalog as it applies to this estate: the method's factor weights,
    every node type with its ratings and resulting criticality, and which inventory node
    types each one matches (or that nothing matches)."""
    return _telecom_profile_out(db)


@router.put("/telecom-criticality", response_model=TelecomProfileOut)
def update_telecom_criticality(
    payload: TelecomProfileUpdate, db: Session = Depends(get_db)
) -> TelecomProfileOut:
    """Merges the submitted slice over the stored profile. Everything is validated and
    clamped by telecom_catalog.normalize_profile on the way in."""
    current = get_telecom_profile(db)
    submitted = payload.model_dump(exclude_unset=True)
    mapping_patch = submitted.pop("mappings", None)
    rule_patch = submitted.pop("node_type_rules", None)
    merged = {**current, **{k: v for k, v in submitted.items() if v is not None}}
    if mapping_patch:
        from app.prioritization.telecom_catalog import mapping_key

        mappings = dict(current["mappings"])
        for value, entry_id in mapping_patch.items():
            if entry_id:
                mappings[value] = entry_id
            else:
                mappings.pop(mapping_key(value), None)
        merged["mappings"] = mappings
    set_telecom_profile(db, merged)
    if rule_patch:
        rules = get_criticality_rules(db)
        node_rules = dict(rules.get("node_type", {}))
        for value, weight in rule_patch.items():
            if weight is None:
                node_rules.pop(value, None)
            elif 1 <= weight <= 10:
                node_rules[value] = weight
            else:
                raise HTTPException(status_code=400, detail="Criticality must be 1-10")
        rules["node_type"] = node_rules
        if not node_rules:
            rules.pop("node_type")
        set_criticality_rules(db, rules)
    return _telecom_profile_out(db)


@router.get("/telecom-criticality/resolve", response_model=TelecomResolveOut)
def resolve_telecom_node_type(node_type: str, db: Session = Depends(get_db)) -> TelecomResolveOut:
    """What the catalog makes of one free-text node type - the "try a name" box."""
    catalog = TelecomCatalog(get_telecom_profile(db))
    entry = catalog.match(node_type)
    if entry is None:
        return TelecomResolveOut(
            node_type=node_type,
            matched=False,
            criticality=DEFAULT_NODE_CRITICALITY,
            reason="No catalog entry matches - this would score the default.",
        )
    return TelecomResolveOut(
        node_type=node_type,
        matched=True,
        entry_id=entry.id,
        entry_name=entry.name,
        criticality=entry.criticality,
        reason=catalog.explain(entry),
    )


@router.get("/telecom-criticality/export")
def export_telecom_catalog(format: str = "xlsx", db: Session = Depends(get_db)):
    """The node criticality catalog as a file: every node type with its five ratings,
    criticality and rationale; how each inventory node type is read; and the method."""
    import csv
    import io

    from fastapi.responses import Response

    profile = _telecom_profile_out(db)
    factor_keys = [f.key for f in profile.factors]
    factor_labels = [f.label for f in profile.factors]
    catalog_header = ["Domain", "Node type", "Criticality (1-10)", *factor_labels,
                      "Matches inventory names", "Why it matters", "Source", "Re-rated"]
    catalog_rows = [
        [e.domain, e.name, e.criticality, *[e.factors.get(k) for k in factor_keys],
         ", ".join(e.aliases), e.rationale, "built-in" if e.builtin else "custom",
         "yes" if e.overridden else ""]
        for e in profile.entries
    ]
    inventory_header = ["Inventory node type", "Hosts", "Read as", "How", "Catalog criticality",
                        "Override", "Criticality used"]
    inventory_rows = [
        [r.value, r.host_count, r.entry_name or "", {"auto": "matched by name", "manual": "mapped by hand",
                                                     "none": "not mapped"}[r.match],
         r.catalog_criticality, r.rule_weight, r.effective_criticality]
        for r in profile.inventory
    ]

    if format == "csv":
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(catalog_header)
        writer.writerows(catalog_rows)
        return Response(
            content=out.getvalue().encode("utf-8-sig"), media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="node-criticality-catalog.csv"'},
        )

    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill

    wb = Workbook()

    def sheet(ws, header, rows, widths):
        ws.append(header)
        for row in rows:
            ws.append(row)
        for cell in ws[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="1F2937")
        for i, width in enumerate(widths, start=1):
            ws.column_dimensions[ws.cell(row=1, column=i).column_letter].width = width
        ws.freeze_panes = "A2"

    ws = wb.active
    ws.title = "Catalog"
    sheet(ws, catalog_header, catalog_rows, [26, 40, 12, *[12] * len(factor_keys), 40, 80, 10, 9])
    sheet(wb.create_sheet("Inventory mapping"), inventory_header, inventory_rows, [30, 8, 40, 16, 12, 10, 12])
    method = wb.create_sheet("Method")
    method.append(["Formula", profile.formula])
    method.append(["Peak share", f"{round(profile.peak_share * 100)}%"])
    method.append([])
    method.append(["Factor", "Weight", "Meaning"])
    total = sum(f.weight for f in profile.factors) or 1
    for f in profile.factors:
        method.append([f.label, f"{round(100 * f.weight / total)}%", f.help])
    method.append([])
    method.append(["Precedence", "Per-asset label > explicit override > telecom catalog > default "
                   f"{profile.default_weight}/10"])
    method.column_dimensions["A"].width = 24
    method.column_dimensions["B"].width = 14
    method.column_dimensions["C"].width = 110
    for row in (1, 4):
        for cell in method[row]:
            cell.font = Font(bold=True)
    buf = io.BytesIO()
    wb.save(buf)
    return Response(
        content=buf.getvalue(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="node-criticality-catalog.xlsx"'},
    )
