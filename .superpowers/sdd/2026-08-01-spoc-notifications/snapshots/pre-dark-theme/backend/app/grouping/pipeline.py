"""Rolls per-host NormalizedFindings into deduplicated VulnerabilityGroup rows.

dedup_key = vulnerability_name + whichever fields are enabled via
app/settings_store.py::get_dedup_fields (admin-configurable, default node_type+OEM - the
original hardcoded spec). Enabled fields can be the built-ins (node_type/oem_vendor/
software_product, backed by first-class columns) or any admin-defined custom template field
(read from HostAsset.custom_fields, populated by inventory match - see
app/settings_store.py::get_valid_dedup_fields). Software product/version are informational
display fields unless explicitly enabled as dedup segments. group_key = dedup_key + "::" +
lob, where lob is the LOB the scan was uploaded into (scan_import.lob_id). The same
vulnerability seen under two LOBs becomes two groups, each with its own owner/status, which is
what makes the "same vulnerability, conflicting status across owners" view in the
vulnerabilities API possible (compare groups sharing a dedup_key).
"""

import uuid

from sqlalchemy.orm import Session

from app.models.finding import NormalizedFinding, RawFinding
from app.models.host_asset import HostAsset
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance
from app.settings_store import get_dedup_fields

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _norm(value: str | None, default: str) -> str:
    if value is None:
        return default
    stripped = value.strip().lower()
    return stripped or default


def compute_dedup_key(
    *,
    vulnerability_name: str,
    node_type: str | None,
    oem_vendor: str | None,
    software_product: str | None,
    host_id: uuid.UUID,
    host_custom_fields: dict | None,
    dedup_fields: list[str],
) -> str:
    """dedup identity = vulnerability_name + whichever configured fields are enabled.

    Built-in fields (node_type/oem_vendor/software_product) read from the arguments above;
    any other configured field is read from host_custom_fields. Fields are processed in a
    fixed (sorted) order regardless of how they're stored in settings, so the key is
    deterministic.

    When an enabled field resolves to blank (no inventory match yet, or this particular host
    never got a value for that custom field), the host's own id is folded into that segment
    instead of a blank placeholder - otherwise every host sharing that blank value would
    collapse into one group, merging unrelated hosts. Once the field is populated, regroup_lob
    rebuilds the group with the real value.
    """
    builtin_values = {
        "node_type": node_type,
        "oem_vendor": oem_vendor,
        "software_product": software_product,
    }
    segments = [_norm(vulnerability_name, "unknown")]
    for field in sorted(dedup_fields):
        raw_value = (
            builtin_values[field]
            if field in builtin_values
            else (host_custom_fields or {}).get(field)
        )
        normalized = _norm(raw_value, "")
        is_blank = not normalized or (field == "node_type" and normalized == "unclassified")
        if is_blank:
            segments.append(f"unclassified:{field}:{host_id}")
        else:
            segments.append(normalized)
    return "|".join(segments)


def compute_group_key(dedup_key: str, lob: str | None) -> str:
    return f"{dedup_key}::{_norm(lob, 'unassigned')}"


def _resolve_scan_lob(db: Session, scan_import_id: uuid.UUID) -> str | None:
    """The LOB a scan was uploaded into, used as the LOB for all of its groups."""
    scan = db.get(ScanImport, scan_import_id)
    if scan is None or scan.lob_id is None:
        return None
    lob = db.get(LineOfBusiness, scan.lob_id)
    return lob.name if lob is not None else None


def regroup_lob(db: Session, lob_id: uuid.UUID | None) -> set[str]:
    """Rebuild every VulnerabilityGroup for one LOB (or the pre-LOB "Unassigned" bucket when
    lob_id is None) from scratch.

    Called after an inventory match populates host node_type/owner/custom_fields: those
    fields feed the dedup_key, so groups created before the match (node_type "Unclassified")
    are stale and must be re-derived. Also called after a scan delete, so a scan's groups
    don't outlive the findings that created them. Deletes the LOB's existing groups/instances
    - manual status edits on those groups are lost, which is acceptable because their identity
    changed - then re-runs grouping over all of the LOB's (or unassigned) scans. Returns
    touched dedup_keys.
    """
    if lob_id is None:
        lob_name = "Unassigned"
        scan_ids = [
            row[0] for row in db.query(ScanImport.id).filter(ScanImport.lob_id.is_(None)).all()
        ]
    else:
        lob = db.get(LineOfBusiness, lob_id)
        if lob is None:
            return set()
        lob_name = lob.name
        scan_ids = [
            row[0]
            for row in db.query(ScanImport.id).filter(ScanImport.lob_id == lob_id).all()
        ]

    stale_group_ids = [
        row[0]
        for row in db.query(VulnerabilityGroup.id)
        .filter(VulnerabilityGroup.lob == lob_name)
        .all()
    ]
    if stale_group_ids:
        db.query(VulnerabilityGroupInstance).filter(
            VulnerabilityGroupInstance.vulnerability_group_id.in_(stale_group_ids)
        ).delete(synchronize_session=False)
        db.query(VulnerabilityGroup).filter(
            VulnerabilityGroup.id.in_(stale_group_ids)
        ).delete(synchronize_session=False)
        db.commit()

    touched: set[str] = set()
    for scan_id in scan_ids:
        touched |= group_scan_findings(db, scan_id)
    return touched


def rebuild_all_groups(db: Session) -> set[str]:
    """Rebuild every LOB's groups platform-wide - used when the dedup_fields setting changes.

    Same destructive-rebuild trade-off as regroup_lob (manual status edits are lost), just
    applied to every LOB instead of one, since dedup_fields is a global setting. Callers are
    expected to gate this behind an explicit admin action (e.g. a "Rebuild groups" button),
    not run it automatically.
    """
    lob_ids = [row[0] for row in db.query(LineOfBusiness.id).all()]
    touched: set[str] = set()
    for lob_id in lob_ids:
        touched |= regroup_lob(db, lob_id)
    return touched


def _merge_aggregates(group: VulnerabilityGroup, normalized: NormalizedFinding, raw: RawFinding) -> None:
    if _SEVERITY_RANK.get(normalized.normalized_severity, 0) > _SEVERITY_RANK.get(
        group.max_severity, 0
    ):
        group.max_severity = normalized.normalized_severity
    if raw.cvss_v3_score is not None and (
        group.max_cvss_v3 is None or raw.cvss_v3_score > group.max_cvss_v3
    ):
        group.max_cvss_v3 = raw.cvss_v3_score
    if raw.cvss_v2_score is not None and (
        group.max_cvss_v2 is None or raw.cvss_v2_score > group.max_cvss_v2
    ):
        group.max_cvss_v2 = raw.cvss_v2_score
    if raw.cve_list:
        group.cve_list = sorted(set(group.cve_list) | set(raw.cve_list))


def group_scan_findings(db: Session, scan_import_id: uuid.UUID) -> set[str]:
    """Group every NormalizedFinding produced by one scan import into VulnerabilityGroups.

    Idempotent: findings that already have a VulnerabilityGroupInstance (e.g. a retried run)
    are skipped for creation but still contribute their dedup_key to the returned set, so
    callers can decide whether to recompute prioritization.
    """
    scan_lob = _resolve_scan_lob(db, scan_import_id)
    dedup_fields = get_dedup_fields(db)

    rows = (
        db.query(NormalizedFinding, RawFinding, HostAsset)
        .join(RawFinding, NormalizedFinding.raw_finding_id == RawFinding.id)
        .join(HostAsset, RawFinding.host_asset_id == HostAsset.id)
        .filter(RawFinding.scan_import_id == scan_import_id)
        .all()
    )

    touched_dedup_keys: set[str] = set()
    touched_group_ids: set[uuid.UUID] = set()
    group_cache: dict[str, VulnerabilityGroup] = {}

    for normalized, raw, host in rows:
        # The scan's LOB is the source of truth; host.lob (set by inventory) is a fallback
        # for pre-LOB scans that never carried a lob_id.
        lob = scan_lob or host.lob
        dedup_key = compute_dedup_key(
            vulnerability_name=normalized.vulnerability_name,
            node_type=host.node_type,
            oem_vendor=normalized.oem_vendor,
            software_product=normalized.software_product,
            host_id=host.id,
            host_custom_fields=host.custom_fields,
            dedup_fields=dedup_fields,
        )
        group_key = compute_group_key(dedup_key, lob)
        touched_dedup_keys.add(dedup_key)

        already_linked = (
            db.query(VulnerabilityGroupInstance.id)
            .filter(VulnerabilityGroupInstance.normalized_finding_id == normalized.id)
            .one_or_none()
        )
        if already_linked is not None:
            continue

        group = group_cache.get(group_key)
        if group is None:
            group = (
                db.query(VulnerabilityGroup)
                .filter(VulnerabilityGroup.group_key == group_key)
                .one_or_none()
            )
        if group is None:
            group = VulnerabilityGroup(
                dedup_key=dedup_key,
                group_key=group_key,
                node_type=host.node_type or "Unclassified",
                vulnerability_name=normalized.vulnerability_name,
                oem_vendor=normalized.oem_vendor,
                software_product=normalized.software_product,
                software_version=normalized.software_version,
                lob=lob or "Unassigned",
                owner=host.owner,
                max_severity=normalized.normalized_severity,
                max_cvss_v3=raw.cvss_v3_score,
                max_cvss_v2=raw.cvss_v2_score,
                cve_list=list(dict.fromkeys(raw.cve_list or [])),
                custom_fields=dict(host.custom_fields or {}),
            )
            db.add(group)
            db.flush()
        else:
            _merge_aggregates(group, normalized, raw)
            # Later hosts can contribute template fields the first host lacked.
            if host.custom_fields:
                merged = dict(group.custom_fields or {})
                for key, value in host.custom_fields.items():
                    if value not in (None, "") and not merged.get(key):
                        merged[key] = value
                group.custom_fields = merged
            if group.owner is None and host.owner:
                group.owner = host.owner

        group_cache[group_key] = group
        touched_group_ids.add(group.id)

        db.add(
            VulnerabilityGroupInstance(
                vulnerability_group_id=group.id,
                normalized_finding_id=normalized.id,
                host_asset_id=host.id,
            )
        )

    db.flush()

    for group_id in touched_group_ids:
        host_count = (
            db.query(VulnerabilityGroupInstance.host_asset_id)
            .filter(VulnerabilityGroupInstance.vulnerability_group_id == group_id)
            .distinct()
            .count()
        )
        db.query(VulnerabilityGroup).filter(VulnerabilityGroup.id == group_id).update(
            {"host_count": host_count}
        )

    db.commit()
    return touched_dedup_keys
