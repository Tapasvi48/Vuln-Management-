import uuid

from pydantic import BaseModel, ConfigDict

from app.schemas.dashboard import CountBucket
from app.schemas.vulnerability_groups import VulnerabilityGroupOut


class HostSummaryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    host_ip: str | None
    host_fqdn: str | None
    netbios_name: str | None
    node_type: str | None
    owner: str | None
    lob: str | None
    # Analyst-assigned per-asset criticality (critical/high/medium/low/info).
    criticality: str | None = None
    # Every inventory template field except node_type/owner, which the inventory match
    # promotes to real host_asset columns (app/ingestion/inventory_matcher.py::_apply_fields).
    # Returned verbatim so the UI can build columns straight off the template.
    custom_fields: dict = {}
    severity_counts: list[CountBucket] = []


class HostListResponse(BaseModel):
    total: int
    items: list[HostSummaryOut]


class HostUpdate(BaseModel):
    """Editable per-asset fields. Only criticality is settable today."""

    criticality: str | None = None


class HostDetailOut(HostSummaryOut):
    # custom_fields is inherited from HostSummaryOut.
    vulnerability_groups: list[VulnerabilityGroupOut]
