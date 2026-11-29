import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.host_asset import CRITICALITY_RANK, HostAsset
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance
from app.schemas.dashboard import CountBucket
from app.schemas.hosts import HostDetailOut, HostListResponse, HostScanOut, HostSummaryOut, HostUpdate
from app.schemas.vulnerability_groups import VulnerabilityGroupOut
from app.vulnerability_groups.queries import get_severity_counts_by_host

router = APIRouter(prefix="/api/hosts", tags=["hosts"])


def _host_columns():
    from sqlalchemy import Text, case, func, literal

    return {
        "host": func.coalesce(HostAsset.host_fqdn, HostAsset.host_ip, HostAsset.netbios_name),
        "host_ip": HostAsset.host_ip,
        "host_fqdn": HostAsset.host_fqdn,
        "netbios_name": HostAsset.netbios_name,
        "lob": HostAsset.lob,
        "node_type": HostAsset.node_type,
        "owner": HostAsset.owner,
        "criticality": HostAsset.criticality,
        "operating_system": HostAsset.operating_system,
        "scanner_uuid": HostAsset.scanner_uuid,
        "last_credentialed": case((HostAsset.last_credentialed.is_(None), literal("Unknown")),
                                  (HostAsset.last_credentialed.is_(True), literal("Yes")), else_=literal("No")),
        "last_scanned_at": case((HostAsset.last_scanned_at.is_(None), literal("Never")),
                                else_=func.to_char(HostAsset.last_scanned_at, "DD/MM/YYYY")),
        "scan_count": func.cast(HostAsset.scan_count, Text),
    }


def _host_expr(key: str):
    if key.startswith("cf."):
        return HostAsset.custom_fields[key[3:]].astext
    return _host_columns().get(key)


def _host_filters(query, cf: str | None, except_key: str | None = None):
    import json

    try:
        filters = json.loads(cf) if cf else {}
    except ValueError:
        filters = {}
    for key, f in (filters or {}).items():
        if key == except_key or not isinstance(f, dict):
            continue
        expr = _host_expr(key)
        if expr is None:
            continue
        values = [str(v) for v in (f.get("values") or [])][:500]
        text = (f.get("text") or "").strip()
        if values:
            query = query.filter(expr.in_(values))
        if text:
            query = query.filter(expr.ilike(f"%{text}%"))
    return query


@router.get("/facets")
def host_facets(column: str, db: Session = Depends(get_db), lob: str | None = None,
                scanned: str | None = None, cf: str | None = None) -> list[dict]:
    from sqlalchemy import func

    expr = _host_expr(column)
    if expr is None:
        raise HTTPException(status_code=400, detail=f"Column {column!r} cannot be filtered")
    query = _host_filters(db.query(HostAsset), cf, except_key=column)
    if lob is not None:
        query = query.filter(HostAsset.lob == lob)
    if scanned == "yes":
        query = query.filter((HostAsset.scan_count > 0) | HostAsset.last_scanned_at.isnot(None))
    elif scanned == "no":
        query = query.filter(((HostAsset.scan_count == 0) | HostAsset.scan_count.is_(None)) & HostAsset.last_scanned_at.is_(None))
    label = expr.label("v")
    rows = (query.with_entities(label, func.count(HostAsset.id)).group_by(label)
            .order_by(func.count(HostAsset.id).desc()).limit(300).all())
    return [{"value": v, "count": n} for v, n in rows if v not in (None, "")]


@router.get("", response_model=HostListResponse)
def list_hosts(
    db: Session = Depends(get_db),
    lob: str | None = None,
    node_type: str | None = None,
    owner: str | None = None,
    criticality: str | None = None,
    search: str | None = None,
    scanned: str | None = None,  # "yes" | "no" - "no" = only known from an inventory
    cf: str | None = None,
    # Up to 50k in one response for the LOB workspace, which filters its hosts in the
    # browser: one request means criticality is worked out once, not once per 500-row page.
    limit: int = Query(default=100, le=50000),
    offset: int = Query(default=0, ge=0),
) -> HostListResponse:
    query = _host_filters(db.query(HostAsset), cf)
    if lob is not None:
        query = query.filter(HostAsset.lob == lob)
    if node_type is not None:
        query = query.filter(HostAsset.node_type == node_type)
    if owner is not None:
        query = query.filter(HostAsset.owner == owner)
    if criticality is not None:
        query = query.filter(HostAsset.criticality == criticality)
    if scanned == "yes":
        query = query.filter((HostAsset.scan_count > 0) | HostAsset.last_scanned_at.isnot(None))
    elif scanned == "no":
        query = query.filter(
            ((HostAsset.scan_count == 0) | HostAsset.scan_count.is_(None))
            & HostAsset.last_scanned_at.is_(None)
        )
    if search:
        like = f"%{search}%"
        query = query.filter(
            (HostAsset.host_ip.ilike(like))
            | (HostAsset.host_fqdn.ilike(like))
            | (HostAsset.netbios_name.ilike(like))
        )

    # Ranked: most critical node first, then the worst open findings, so the asset list and
    # the LOB workspace read as a to-do list rather than an alphabetical inventory.
    from app.prioritization.pipeline import host_node_criticality
    from app.prioritization.telecom_catalog import TelecomCatalog
    from app.settings_store import get_criticality_rules, get_telecom_profile

    rules = get_criticality_rules(db)
    catalog = TelecomCatalog(get_telecom_profile(db))
    all_hosts = query.all()
    total = len(all_hosts)
    crit = {h.id: host_node_criticality(h, rules, catalog) for h in all_hosts}
    all_counts = get_severity_counts_by_host(db, [h.id for h in all_hosts])
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}

    def worst(host_id) -> tuple:
        buckets = {b.key: b.count for b in all_counts.get(host_id, [])}
        return tuple(buckets.get(k, 0) for k in sorted(sev_rank, key=lambda k: -sev_rank[k]))

    all_hosts.sort(key=lambda h: (-crit[h.id].value, tuple(-n for n in worst(h.id)), h.host_key))
    hosts = all_hosts[offset: offset + limit]
    counts_by_host = all_counts

    items = [
        HostSummaryOut(
            id=h.id,
            host_ip=h.host_ip,
            host_fqdn=h.host_fqdn,
            netbios_name=h.netbios_name,
            node_type=h.node_type,
            owner=h.owner,
            lob=h.lob,
            criticality=h.criticality,
            custom_fields=h.custom_fields or {},
            scanner_uuid=h.scanner_uuid,
            mac_address=h.mac_address,
            operating_system=h.operating_system,
            last_scanned_at=h.last_scanned_at,
            last_credentialed=h.last_credentialed,
            scan_count=h.scan_count or 0,
            severity_counts=counts_by_host.get(h.id, []),
            node_criticality=crit[h.id].value,
            node_criticality_source=crit[h.id].source,
            node_criticality_reason=crit[h.id].reason,
        )
        for h in hosts
    ]
    return HostListResponse(total=total, items=items)


@router.patch("/{host_id}", response_model=HostSummaryOut)
def update_host(
    host_id: uuid.UUID,
    body: HostUpdate,
    db: Session = Depends(get_db),
) -> HostSummaryOut:
    """Updates the editable per-asset fields. criticality is validated against
    CRITICALITY_RANK so a typo cannot poison the node_criticality signal."""

    host = db.get(HostAsset, host_id)
    if host is None:
        raise HTTPException(status_code=404, detail="Host not found")

    # exclude_unset distinguishes "field omitted" from "explicitly null", so the UI can clear
    # an assigned criticality back to unset.
    data = body.model_dump(exclude_unset=True)
    if "criticality" in data:
        criticality = data["criticality"]
        if criticality is not None and criticality not in CRITICALITY_RANK:
            raise HTTPException(
                status_code=422,
                detail=f"Invalid criticality {criticality!r}; must be one of "
                + ", ".join(CRITICALITY_RANK),
            )
        host.criticality = criticality
    db.add(host)
    db.commit()
    db.refresh(host)

    counts_by_host = get_severity_counts_by_host(db, [host.id])
    return HostSummaryOut(
        id=host.id,
        host_ip=host.host_ip,
        host_fqdn=host.host_fqdn,
        netbios_name=host.netbios_name,
        node_type=host.node_type,
        owner=host.owner,
        lob=host.lob,
        criticality=host.criticality,
        custom_fields=host.custom_fields or {},
        scanner_uuid=host.scanner_uuid,
        mac_address=host.mac_address,
        operating_system=host.operating_system,
        last_scanned_at=host.last_scanned_at,
        last_credentialed=host.last_credentialed,
        scan_count=host.scan_count or 0,
        severity_counts=counts_by_host.get(host.id, []),
    )


@router.get("/{host_id}", response_model=HostDetailOut)
def get_host(host_id: uuid.UUID, db: Session = Depends(get_db)) -> HostDetailOut:
    host = db.get(HostAsset, host_id)
    if host is None:
        raise HTTPException(status_code=404, detail="Host not found")

    group_ids = (
        db.query(VulnerabilityGroupInstance.vulnerability_group_id)
        .filter(VulnerabilityGroupInstance.host_asset_id == host_id)
        .distinct()
    )
    groups = db.query(VulnerabilityGroup).filter(VulnerabilityGroup.id.in_(group_ids)).all()

    severity_counts: dict[str, int] = {}
    for g in groups:
        severity_counts[g.max_severity] = severity_counts.get(g.max_severity, 0) + 1

    return HostDetailOut(
        id=host.id,
        host_ip=host.host_ip,
        host_fqdn=host.host_fqdn,
        netbios_name=host.netbios_name,
        node_type=host.node_type,
        owner=host.owner,
        lob=host.lob,
        criticality=host.criticality,
        custom_fields=host.custom_fields or {},
        scanner_uuid=host.scanner_uuid,
        mac_address=host.mac_address,
        operating_system=host.operating_system,
        last_scanned_at=host.last_scanned_at,
        last_credentialed=host.last_credentialed,
        scan_count=host.scan_count or 0,
        severity_counts=[CountBucket(key=k, count=v) for k, v in severity_counts.items()],
        vulnerability_groups=[VulnerabilityGroupOut.model_validate(g) for g in groups],
    )


@router.get("/{host_id}/scans", response_model=list[HostScanOut])
def host_scans(host_id: uuid.UUID, db: Session = Depends(get_db)) -> list[HostScanOut]:
    """Every scan that covered this asset, newest first - when, how, and what it found."""
    from app.models.host_scan import HostScan
    from app.models.scan_import import ScanImport

    rows = (
        db.query(HostScan, ScanImport.filename, ScanImport.source)
        .join(ScanImport, ScanImport.id == HostScan.scan_import_id)
        .filter(HostScan.host_asset_id == host_id)
        .order_by(HostScan.scan_ended_at.desc().nullslast())
        .limit(200)
        .all()
    )
    return [
        HostScanOut.model_validate(hs).model_copy(update={"scan_name": name, "scan_source": source})
        for hs, name, source in rows
    ]
