import uuid

from pydantic import BaseModel


class AttackSurfaceVuln(BaseModel):
    id: uuid.UUID
    vulnerability_name: str
    max_severity: str
    priority_bucket: str | None
    is_kev: bool
    risk_score: float | None
    cve_list: list[str]


class AttackSurfaceService(BaseModel):
    """One exposed port/service on the host, and the vulnerabilities found on it.

    `port`/`protocol` are null for the host-local bucket (`is_local` true), which collects
    findings the scanner reported on port 0 - patch-level and local checks that are not a
    network service.
    """

    port: int | None
    protocol: str | None
    service: str
    is_local: bool
    vulnerabilities: list[AttackSurfaceVuln]


class AttackSurfaceOut(BaseModel):
    host_id: uuid.UUID
    host_name: str
    lob: str | None
    node_type: str | None
    owner: str | None
    criticality: str | None
    services: list[AttackSurfaceService]
