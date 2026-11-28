"""Match an inventory spreadsheet to scanned hosts and stamp template fields onto them.

Runs inside a FastAPI BackgroundTasks job (owns its own DB session), mirroring
app/ingestion/pipeline.run_ingestion. The admin-supplied column_mapping says which column
identifies the host, which host field it matches (fqdn/ip/netbios), and which columns feed
which template fields. After writing node_type/owner/custom_fields/lob onto matched hosts,
the LOB is fully re-grouped (node_type feeds the dedup_key). Re-prioritization is left to
the Prioritization Test page while in POC mode.
"""

import logging
import uuid
from collections.abc import Callable

from sqlalchemy.orm import Session

from app.grouping.pipeline import regroup_lob
from app.ingestion.inventory_parser import parse_inventory
from app.models.host_asset import HostAsset
from app.models.inventory_import import InventoryImport, InventoryRecord
from app.models.line_of_business import LineOfBusiness

logger = logging.getLogger(__name__)

# host_id_field value -> HostAsset attribute used for matching.
_HOST_FIELD_ATTR = {
    "fqdn": "host_fqdn",
    "ip": "host_ip",
    "netbios": "netbios_name",
}

# Template field_keys that map to first-class HostAsset columns rather than custom_fields.
_HOST_COLUMN_FIELDS = {"node_type", "owner"}


def _build_host_index(db: Session, host_attr: str) -> dict[str, list[HostAsset]]:
    index: dict[str, list[HostAsset]] = {}
    for host in db.query(HostAsset).all():
        value = getattr(host, host_attr)
        if value:
            index.setdefault(value.strip().lower(), []).append(host)
    return index


def _apply_fields(host: HostAsset, mapped: dict[str, str], lob_name: str) -> None:
    custom = dict(host.custom_fields or {})
    for field_key, value in mapped.items():
        if value in (None, ""):
            continue
        if field_key == "node_type":
            host.node_type = value
        elif field_key == "owner":
            host.owner = value
        else:
            custom[field_key] = value
    host.custom_fields = custom
    host.lob = lob_name


def run_inventory_match(
    inventory_import_id: uuid.UUID, session_factory: Callable[[], Session]
) -> None:
    db: Session = session_factory()
    try:
        inv = db.get(InventoryImport, inventory_import_id)
        if inv is None:
            logger.error("inventory_import %s not found, aborting match", inventory_import_id)
            return

        lob = db.get(LineOfBusiness, inv.lob_id)
        lob_name = lob.name if lob is not None else "Unassigned"

        mapping = inv.column_mapping or {}
        host_id_column = mapping.get("host_id_column")
        host_id_field = mapping.get("host_id_field")
        field_map: dict[str, str] = mapping.get("field_map", {})
        host_attr = _HOST_FIELD_ATTR.get(host_id_field)
        if not host_id_column or host_attr is None:
            raise ValueError("column_mapping requires host_id_column and a valid host_id_field")

        inv.status = "matching"
        db.commit()

        with open(inv.storage_path, "rb") as fh:
            contents = fh.read()
        _columns, rows = parse_inventory(contents, inv.file_format)

        host_index = _build_host_index(db, host_attr)

        matched = 0
        unmatched = 0
        for row in rows:
            identifier = (row.get(host_id_column) or "").strip()
            mapped = {
                field_key: row.get(column, "")
                for field_key, column in field_map.items()
                if column
            }
            hosts = host_index.get(identifier.lower(), []) if identifier else []

            record = InventoryRecord(
                inventory_import_id=inv.id,
                host_identifier=identifier or None,
                matched_host_asset_id=hosts[0].id if hosts else None,
                row=row,
                mapped_fields=mapped,
            )
            db.add(record)

            if hosts:
                matched += 1
                for host in hosts:
                    _apply_fields(host, mapped, lob_name)
            else:
                unmatched += 1

        inv.row_count = len(rows)
        inv.matched_count = matched
        inv.unmatched_count = unmatched
        db.commit()

        # node_type/custom fields just changed on the hosts -> rebuild this LOB's groups so
        # the dedup_key reflects the classification, then rescore them: node criticality
        # comes from the node type, so scores carried over from before the inventory are
        # stale. Scoring is arithmetic over cached intel, so this is quick.
        touched = regroup_lob(db, inv.lob_id)
        if touched:
            try:
                from app.prioritization.pipeline import prioritize_dedup_keys

                prioritize_dedup_keys(db, touched, session_factory=session_factory)
            except Exception:
                logger.exception("Rescore after inventory match failed for import=%s", inventory_import_id)
                db.rollback()

        inv.status = "complete"
        db.commit()
        logger.info(
            "Inventory match complete for import=%s: %d matched, %d unmatched",
            inventory_import_id,
            matched,
            unmatched,
        )
    except Exception as exc:
        logger.exception("Inventory match failed for import=%s", inventory_import_id)
        db.rollback()
        inv = db.get(InventoryImport, inventory_import_id)
        if inv is not None:
            inv.status = "failed"
            inv.error_message = str(exc)[:2000]
            db.commit()
    finally:
        db.close()
