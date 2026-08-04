"""Orchestrates parse -> normalize -> host resolution for one uploaded scan.

Runs inside a FastAPI BackgroundTasks job, so it owns its own DB session
(the request-scoped session is gone by the time this executes).
"""

import logging
import uuid
from collections.abc import Callable, Iterator

from sqlalchemy.orm import Session

from app.grouping.pipeline import group_scan_findings
from app.ingestion.nessus_csv_parser import parse_nessus_csv_file
from app.ingestion.nessus_xml_parser import ParsedHostFinding, parse_nessus_file
from app.ingestion.normalizer import extract_software_identity, normalized_severity_from_raw
from app.models.finding import NormalizedFinding, RawFinding
from app.prioritization.sop_matcher import find_matching_sop_rule, load_active_rules
from app.models.host_asset import HostAsset
from app.models.scan_import import ScanImport
logger = logging.getLogger(__name__)

BATCH_SIZE = 500

_PARSERS: dict[str, Callable[[str], Iterator[ParsedHostFinding]]] = {
    "nessus_xml": parse_nessus_file,
    "tenable_csv": parse_nessus_csv_file,
}


def _host_key(item: ParsedHostFinding, scan_import_id: uuid.UUID, row_index: int) -> str:
    # Falling back to a literal "unknown" here used to collapse every host-less row across
    # every scan ever ingested onto one HostAsset (host_key is globally unique) - silently
    # merging unrelated hosts. Scope the fallback to this scan+row instead so it never
    # collides with anything else.
    return (
        item.host_fqdn
        or item.netbios_name
        or item.host_ip
        or item.host_id_ext
        or f"unidentified:{scan_import_id}:{row_index}"
    )


def _get_or_create_host_asset(
    db: Session,
    item: ParsedHostFinding,
    cache: dict[str, HostAsset],
    scan_import_id: uuid.UUID,
    row_index: int,
) -> HostAsset:
    key = _host_key(item, scan_import_id, row_index)
    host = cache.get(key)
    if host is not None:
        return host

    host = db.query(HostAsset).filter(HostAsset.host_key == key).one_or_none()
    if host is None:
        host = HostAsset(
            host_key=key,
            host_ip=item.host_ip,
            host_fqdn=item.host_fqdn,
            netbios_name=item.netbios_name,
        )
        db.add(host)
        db.flush()
    cache[key] = host
    return host


def _flush_batch(db: Session, batch: list[RawFinding]) -> None:
    db.add_all(batch)
    db.flush()

    # SOP rules are evaluated at ingestion: a match overrides the normalized severity with the
    # rule's target bucket and records the badge + the pre-override severity on the finding.
    # Rules are loaded once per batch so a thousand-finding upload is not a query per row.
    sop_rules = load_active_rules(db)

    for raw in batch:
        cpe, vendor, product, version = extract_software_identity(
            raw.plugin_output, explicit_cpe=(raw.raw_row or {}).get("cpe")
        )
        base_severity = normalized_severity_from_raw(raw.severity, raw.cvss_v3_score)
        rule = find_matching_sop_rule(
            db,
            vulnerability_name=raw.plugin_name.strip() or raw.plugin_id,
            software_product=product,
            cve_list=raw.cve_list,
            plugin_ids={raw.plugin_id},
            rules=sop_rules,
        )
        db.add(
            NormalizedFinding(
                raw_finding_id=raw.id,
                vulnerability_name=raw.plugin_name.strip() or raw.plugin_id,
                normalized_severity=rule.priority_bucket if rule else base_severity,
                sop_rule_name=rule.name if rule else None,
                severity_overridden=bool(rule),
                original_normalized_severity=base_severity,
                cpe=cpe,
                oem_vendor=vendor,
                software_product=product,
                software_version=version,
                primary_cve=raw.cve_list[0] if raw.cve_list else None,
            )
        )

    db.commit()


def run_ingestion(
    scan_import_id: uuid.UUID, file_path: str, session_factory: Callable[[], Session]
) -> None:
    db: Session = session_factory()
    try:
        scan_import = db.get(ScanImport, scan_import_id)
        if scan_import is None:
            logger.error("scan_import %s not found, aborting ingestion", scan_import_id)
            return

        parse_file = _PARSERS.get(scan_import.file_format)
        if parse_file is None:
            raise ValueError(f"Unsupported file_format '{scan_import.file_format}'")

        scan_import.status = "parsing"
        db.commit()

        batch: list[RawFinding] = []
        host_cache: dict[str, HostAsset] = {}
        finding_count = 0

        for row_index, item in enumerate(parse_file(file_path)):
            host = _get_or_create_host_asset(db, item, host_cache, scan_import_id, row_index)

            batch.append(
                RawFinding(
                    scan_import_id=scan_import_id,
                    host_asset_id=host.id,
                    host_ip=item.host_ip,
                    host_fqdn=item.host_fqdn,
                    netbios_name=item.netbios_name,
                    mac_address=item.mac_address,
                    plugin_id=item.plugin_id,
                    plugin_name=item.plugin_name,
                    severity=item.severity,
                    cvss_v2_score=item.cvss_v2_score,
                    cvss_v3_score=item.cvss_v3_score,
                    cve_list=item.cve_list,
                    description=item.description,
                    solution=item.solution,
                    plugin_output=item.plugin_output,
                    vpr_score=item.vpr_score,
                    exploit_available=item.exploit_available,
                    raw_row=item.raw_row,
                )
            )
            finding_count += 1

            if len(batch) >= BATCH_SIZE:
                scan_import.status = "normalizing"
                _flush_batch(db, batch)
                batch = []

        if batch:
            _flush_batch(db, batch)

        scan_import.status = "deduping"
        db.commit()
        touched_dedup_keys = group_scan_findings(db, scan_import_id)

        # Bulk AI prioritization at upload time is intentionally DISABLED for the POC phase:
        # thousands of dedup_keys x one Ollama call each stalls ingestion for hours. Groups
        # stay unscored ("priority_bucket" null) until an admin runs a hand-picked batch on
        # the Prioritization Test page, or "Reprioritize selected" / the global reprioritize
        # on the Vulnerabilities page.
        scan_import.finding_count = finding_count
        scan_import.groups_total = len(touched_dedup_keys)
        scan_import.groups_prioritized = 0
        scan_import.status = "complete"
        db.commit()
        logger.info(
            "Ingestion complete for scan_import=%s, %d findings, %d groups (prioritization skipped - POC mode)",
            scan_import_id,
            finding_count,
            len(touched_dedup_keys),
        )
    except Exception as exc:
        logger.exception("Ingestion failed for scan_import=%s", scan_import_id)
        db.rollback()
        scan_import = db.get(ScanImport, scan_import_id)
        if scan_import is not None:
            scan_import.status = "failed"
            scan_import.error_message = str(exc)[:2000]
            db.commit()
    finally:
        db.close()
