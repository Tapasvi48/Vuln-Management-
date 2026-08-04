from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.finding import RawFinding
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.models.vulnerability_group import VulnerabilityGroup
from app.schemas.dashboard import (
    BreakdownRow,
    ConflictingGroupRow,
    CountBucket,
    DashboardBreakdown,
    DashboardSummary,
)
from app.vulnerability_groups.queries import get_conflicting_dedup_keys

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])

# Named columns admins can group/split by. Anything else is treated as a custom template
# field stored in vulnerability_group.custom_fields (JSONB).
_NAMED_FIELDS = {
    "owner": VulnerabilityGroup.owner,
    "oem_vendor": VulnerabilityGroup.oem_vendor,
    "node_type": VulnerabilityGroup.node_type,
    "lob": VulnerabilityGroup.lob,
    "solution_status": VulnerabilityGroup.solution_status,
    "status": VulnerabilityGroup.status,
    "priority_bucket": VulnerabilityGroup.priority_bucket,
    "max_severity": VulnerabilityGroup.max_severity,
}


# Fields whose authoritative source is the uploaded inventory spreadsheet, not the scan.
#
# oem_vendor is the case that matters: the VulnerabilityGroup.oem_vendor *column* is filled by
# app/ingestion/pipeline.py from extract_software_identity(), i.e. it is a vendor guessed out
# of the scan's CPE string. The OEM an analyst actually reports on is a template field mapped
# from the inventory (app/ingestion/inventory_matcher.py writes anything that is not
# node_type/owner into HostAsset.custom_fields, which app/grouping/pipeline.py copies onto
# VulnerabilityGroup.custom_fields).
#
# So for reporting we read the inventory value first and only fall back to the scan-parsed
# vendor when no inventory column has been mapped to that key yet. This affects the dashboard
# only - ingestion, dedup_key computation and the stored column are untouched.
# Named column -> the inventory template field that should take precedence over it. The
# inventory key is NOT assumed to match the column name: OEM arrives from the uploaded
# inventory as "hardware_make_oem" (values like "Ciena Site Manager", "TNMS"), whereas the
# oem_vendor COLUMN holds a software vendor that app/ingestion/normalizer.py regex-parses out
# of the scan's CPE string (values like "openbsd", "ntp", "jquery"). They are different facts
# with the same-sounding name, so grouping on the column alone reports the scan's guess.
_INVENTORY_FIRST_FIELDS = {"oem_vendor": "hardware_make_oem"}


def _field_expr(field_key: str):
    """SQL expression for a group_by/status field.

    Resolution order: an inventory-sourced template field (JSONB) coalesced over its
    scan-derived column, else a plain named column, else a JSONB custom template field.
    """
    column = _NAMED_FIELDS.get(field_key)
    inventory_key = _INVENTORY_FIRST_FIELDS.get(field_key)
    if inventory_key is not None and column is not None:
        return func.coalesce(
            func.nullif(VulnerabilityGroup.custom_fields[inventory_key].astext, ""), column
        )
    if column is not None:
        return column
    return VulnerabilityGroup.custom_fields[field_key].astext


def _counts_by(db: Session, column, lob: str | None) -> list[CountBucket]:
    query = db.query(column, func.count(VulnerabilityGroup.id))
    if lob is not None:
        query = query.filter(VulnerabilityGroup.lob == lob)
    rows = query.group_by(column).order_by(func.count(VulnerabilityGroup.id).desc()).all()
    return [CountBucket(key=key or "Unassigned", count=count) for key, count in rows]


@router.get("/summary", response_model=DashboardSummary)
def get_dashboard_summary(
    lob: str | None = None, db: Session = Depends(get_db)
) -> DashboardSummary:
    base = db.query(VulnerabilityGroup)
    if lob is not None:
        base = base.filter(VulnerabilityGroup.lob == lob)
    total_groups = base.count()

    raw_query = db.query(RawFinding)
    if lob is not None:
        raw_query = (
            raw_query.join(ScanImport, RawFinding.scan_import_id == ScanImport.id)
            .join(LineOfBusiness, ScanImport.lob_id == LineOfBusiness.id)
            .filter(LineOfBusiness.name == lob)
        )
    total_raw_findings = raw_query.count()

    conflicting_keys = get_conflicting_dedup_keys(db)
    conflicting_query = (
        db.query(VulnerabilityGroup)
        .filter(VulnerabilityGroup.dedup_key.in_(conflicting_keys))
        if conflicting_keys
        else None
    )
    if conflicting_query is not None and lob is not None:
        conflicting_query = conflicting_query.filter(VulnerabilityGroup.lob == lob)
    conflicting_rows = (
        conflicting_query.order_by(VulnerabilityGroup.dedup_key).all()
        if conflicting_query is not None
        else []
    )

    return DashboardSummary(
        total_groups=total_groups,
        total_raw_findings=total_raw_findings,
        by_severity=_counts_by(db, VulnerabilityGroup.max_severity, lob),
        by_priority_bucket=_counts_by(db, VulnerabilityGroup.priority_bucket, lob),
        by_owner=_counts_by(db, VulnerabilityGroup.owner, lob),
        by_lob=_counts_by(db, VulnerabilityGroup.lob, lob),
        by_node_type=_counts_by(db, VulnerabilityGroup.node_type, lob),
        by_solution_status=_counts_by(db, VulnerabilityGroup.solution_status, lob),
        conflicting_status=[
            ConflictingGroupRow(
                group_id=g.id,
                dedup_key=g.dedup_key,
                vulnerability_name=g.vulnerability_name,
                lob=g.lob,
                owner=g.owner,
                solution_status=g.solution_status,
            )
            for g in conflicting_rows
        ],
    )


@router.get("/breakdown", response_model=DashboardBreakdown)
def get_breakdown(
    group_by: str,
    lob: str | None = None,
    status_dimension: str = "solution_status",
    db: Session = Depends(get_db),
) -> DashboardBreakdown:
    """Vulnerability status split by a template field (person/OEM/etc.) within a LOB (#6).

    Returns one row per value of `group_by`, each carrying counts split by
    `status_dimension` (solution_status by default; also status / priority_bucket / etc.).
    """
    if status_dimension not in _NAMED_FIELDS:
        raise HTTPException(
            status_code=400,
            detail=f"status_dimension must be one of {sorted(_NAMED_FIELDS)}",
        )

    group_expr = _field_expr(group_by)
    status_expr = _field_expr(status_dimension)

    query = db.query(group_expr, status_expr, func.count(VulnerabilityGroup.id))
    if lob is not None:
        query = query.filter(VulnerabilityGroup.lob == lob)
    rows = query.group_by(group_expr, status_expr).all()

    grouped: dict[str, dict[str, int]] = {}
    totals: dict[str, int] = {}
    for group_value, status_value, count in rows:
        gkey = group_value or "Unassigned"
        skey = status_value or "unassigned"
        grouped.setdefault(gkey, {})[skey] = grouped.setdefault(gkey, {}).get(skey, 0) + count
        totals[gkey] = totals.get(gkey, 0) + count

    result_rows = [
        BreakdownRow(
            key=gkey,
            total=totals[gkey],
            statuses=[
                CountBucket(key=skey, count=cnt)
                for skey, cnt in sorted(statuses.items(), key=lambda kv: kv[1], reverse=True)
            ],
        )
        for gkey, statuses in sorted(grouped.items(), key=lambda kv: totals[kv[0]], reverse=True)
    ]

    return DashboardBreakdown(
        lob=lob,
        group_by=group_by,
        status_dimension=status_dimension,
        rows=result_rows,
    )
