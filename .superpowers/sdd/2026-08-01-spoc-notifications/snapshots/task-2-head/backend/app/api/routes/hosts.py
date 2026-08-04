import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.host_asset import HostAsset
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance
from app.schemas.dashboard import CountBucket
from app.schemas.hosts import HostDetailOut, HostListResponse, HostSummaryOut
from app.schemas.vulnerability_groups import VulnerabilityGroupOut
from app.vulnerability_groups.queries import get_severity_counts_by_host

router = APIRouter(prefix="/api/hosts", tags=["hosts"])


@router.get("", response_model=HostListResponse)
def list_hosts(
    db: Session = Depends(get_db),
    lob: str | None = None,
    node_type: str | None = None,
    owner: str | None = None,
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
            custom_fields=h.custom_fields or {},
            severity_counts=counts_by_host.get(h.id, []),
        )
        for h in hosts
    ]
    return HostListResponse(total=total, items=items)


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
        custom_fields=host.custom_fields or {},
        severity_counts=[CountBucket(key=k, count=v) for k, v in severity_counts.items()],
        vulnerability_groups=[VulnerabilityGroupOut.model_validate(g) for g in groups],
    )
