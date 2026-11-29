"""Wire shapes for the CrowdStrike Falcon integration.

SECURITY: same contract as app/schemas/exploit_settings.py - the API client ID and secret
only ever travel inbound. Everything outbound describes them (set / masked hint / source).
"""

from pydantic import BaseModel

from app.schemas.exploit_settings import ApiKeyStatus


class CrowdStrikeSettingsOut(BaseModel):
    api_base: str
    client_id: ApiKeyStatus
    client_secret: ApiKeyStatus
    use_intel_api: bool
    # Adversary names that earn the telecom_threat_actor evidence tier.
    telecom_actors: list[str]
    default_telecom_actors: list[str]


class CrowdStrikeSettingsUpdate(BaseModel):
    """Write-only patch: a blank/omitted credential means "leave the stored one alone"."""

    api_base: str | None = None
    client_id: str | None = None
    client_secret: str | None = None
    clear_credentials: bool = False
    use_intel_api: bool | None = None
    telecom_actors: list[str] | None = None


class CrowdStrikeStatusOut(BaseModel):
    configured: bool
    # Last (or running) sync, as written by crowdstrike_client.sync / import_csv.
    sync: dict | None = None
    # What is in the local table right now.
    total_cves: int
    by_exprt: dict[str, int]
    actively_used: int
    cisa_kev: int
    with_actors: int
    telecom_actor_cves: int
    last_synced_at: str | None = None
    # Of the CVEs in the platform's own scan data, how many CrowdStrike has a row for. The
    # remainder is scored from the public feeds.
    scan_cves: int
    scan_cves_covered: int


class CrowdStrikeSyncIn(BaseModel):
    # False (default) = only scan CVEs not looked up in the last day; True = all scan CVEs again.
    full: bool = False
    include_estate: bool | None = None  # older clients; True means full


class CrowdStrikeCveOut(BaseModel):
    cve_id: str
    exprt_rating: str | None
    exploit_status: int | None
    exploit_status_label: str | None
    base_score: float | None
    severity: str | None
    is_cisa_kev: bool
    actors: list[str]
    telecom_actors: list[str]
    description: str | None
    remediation: list[dict]
    vendor_advisory: list[str] = []
    references: list[str] = []
    sensor_host_count: int
    source: str
    synced_at: str | None
    # Whether this CVE occurs in the platform's own scan data.
    in_scans: bool


class CrowdStrikeCveListOut(BaseModel):
    total: int
    items: list[CrowdStrikeCveOut]
