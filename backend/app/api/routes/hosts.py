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


@router.get("", response_model=HostListResponse)
def list_hosts(
    db: Session = Depends(get_db),
    lob: str | None = None,
    node_type: str | None = None,
    owner: str | None = None,
    criticality: str | None = None,
    search: str | None = None,
    limit: int = Query(default=100, le=500),
    offset: int = Query(default=0, ge=0),
) -> HostListResponse:
    query = db.query(HostAsset)
    if lob is not None:
        query = query.filter(HostAsset.lob == lob)
    if node_type is not None:
        query = query.filter(HostAsset.node_type == node_type)
    if owner is not None:
        query = query.filter(HostAsset.owner == owner)
    if criticality is not None:
        query = query.filter(HostAsset.criticality == criticality)
    if search:
        like = f"%{search}%"
        query = query.filter(
            (HostAsset.host_ip.ilike(like))
            | (HostAsset.host_fqdn.ilike(like))
            | (HostAsset.netbios_name.ilike(like))
        )

    total = query.count()
    hosts = query.order_by(HostAsset.host_key).offset(offset).limit(limit).all()
    counts_by_host = get_severity_counts_by_host(db, [h.id for h in hosts])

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
