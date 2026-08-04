from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.finding import NormalizedFinding, RawFinding
from app.models.host_asset import HostAsset
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.schemas.findings import FindingListResponse, FindingOut

router = APIRouter(prefix="/api/findings", tags=["findings"])

# Canonical raw_row key -> normalized CSV headers that carry the same value. Rows ingested
# before the parser learned these aliases only have them inside raw_row["source_columns"],
# keyed by the exact original header, so fall back to matching the header by shape.
_RAW_ROW_HEADER_ALIASES: dict[str, tuple[str, ...]] = {
    "protocol": ("protocol",),
    "port": ("port",),
    "cpe": ("cpe",),
    "cvss_v2_temporal_score": ("cvssv2temporalscore", "cvssv20temporalscore"),
    "cvss_v3_temporal_score": ("cvssv3temporalscore", "cvssv30temporalscore"),
    "cvss_v2_vector": ("cvssv2vector", "cvssv20vector"),
    "cvss_v3_vector": ("cvssv3vector", "cvssv30vector"),
    "exploit_ease": ("exploitease",),
}


def _normalize_header(header: str) -> str:
    return "".join(ch for ch in header.strip().lower() if ch.isalnum())


def _raw_value(raw_row: dict, key: str) -> str | None:
    """Read a scan field out of raw_row, falling back to the verbatim source columns."""
    value = raw_row.get(key)
    if value not in (None, ""):
        return str(value)

    source_columns = raw_row.get("source_columns")
    if not isinstance(source_columns, dict):
        return None
    wanted = _RAW_ROW_HEADER_ALIASES.get(key, (key,))
    for header, raw in source_columns.items():
        if raw in (None, "") or _normalize_header(str(header)) not in wanted:
            continue
        return str(raw)
    return None


def _raw_float(raw_row: dict, key: str) -> float | None:
    value = _raw_value(raw_row, key)
    if value is None:
        return None
    try:
        return float(value)
    except ValueError:
        return None


@router.get("", response_model=FindingListResponse)
def list_findings(
    db: Session = Depends(get_db),
    limit: int = Query(default=100, le=500),
    offset: int = Query(default=0, ge=0),
    lob: str | None = None,
) -> FindingListResponse:
    query = (
        db.query(NormalizedFinding, RawFinding, HostAsset)
        .join(RawFinding, NormalizedFinding.raw_finding_id == RawFinding.id)
        .outerjoin(HostAsset, RawFinding.host_asset_id == HostAsset.id)
    )
    if lob is not None:
        # Scope to the LOB the scan was uploaded into (the segregation boundary).
        query = (
            query.join(ScanImport, RawFinding.scan_import_id == ScanImport.id)
            .join(LineOfBusiness, ScanImport.lob_id == LineOfBusiness.id)
            .filter(LineOfBusiness.name == lob)
        )

    query = query.order_by(RawFinding.severity.desc())
    total = query.count()
    rows = query.offset(offset).limit(limit).all()

    items = []
    for normalized, raw, host in rows:
        raw_row = raw.raw_row or {}
        items.append(
            FindingOut(
                id=normalized.id,
                host_ip=raw.host_ip,
                host_fqdn=raw.host_fqdn,
                mac_address=raw.mac_address,
                vulnerability_name=normalized.vulnerability_name,
                normalized_severity=normalized.normalized_severity,
                sop_rule_name=normalized.sop_rule_name,
                severity_overridden=normalized.severity_overridden,
                original_normalized_severity=normalized.original_normalized_severity,
                cvss_v3_score=raw.cvss_v3_score,
                cvss_v2_score=raw.cvss_v2_score,
                vpr_score=raw.vpr_score,
                exploit_available=raw.exploit_available,
                primary_cve=normalized.primary_cve,
                oem_vendor=normalized.oem_vendor,
                software_product=normalized.software_product,
                software_version=normalized.software_version,
                plugin_id=raw.plugin_id,
                plugin_name=raw.plugin_name,
                protocol=_raw_value(raw_row, "protocol"),
                port=_raw_value(raw_row, "port"),
                plugin_output=raw.plugin_output,
                description=raw.description,
                solution=raw.solution,
                # normalized.cpe is the parsed CPE the OEM/product regex ran on; raw_row
                # keeps the scanner's original string when normalization dropped it.
                cpe=normalized.cpe or _raw_value(raw_row, "cpe"),
                cve_list=raw.cve_list or [],
                exploit_ease=_raw_value(raw_row, "exploit_ease"),
                cvss_v2_temporal_score=_raw_float(raw_row, "cvss_v2_temporal_score"),
                cvss_v3_temporal_score=_raw_float(raw_row, "cvss_v3_temporal_score"),
                cvss_v2_vector=_raw_value(raw_row, "cvss_v2_vector"),
                cvss_v3_vector=_raw_value(raw_row, "cvss_v3_vector"),
                node_type=host.node_type if host else None,
                owner=host.owner if host else None,
                lob=host.lob if host else None,
                host_custom_fields=(host.custom_fields or {}) if host else {},
                raw_row=raw_row,
            )
        )
    return FindingListResponse(total=total, items=items)
