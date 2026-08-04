import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

# System field keys seeded on migration - see 0002_template_dedup_prioritization.py.
SYSTEM_FIELD_KEYS = {"node_type", "lob", "owner", "status", "solution_status"}

# Where a field's value comes from. This is the distinction that makes the template
# trustworthy: the same word can mean two different facts depending on origin (OEM is the
# clearest case - see SOURCE_SCAN below).
SOURCE_SCAN = "scan"  # parsed from the scanner export; column names are FIXED
SOURCE_INVENTORY = "inventory"  # mapped from the uploaded inventory, remapped every upload
SOURCE_WORKFLOW = "workflow"  # set inside the platform (status, owner assignment)
SOURCE_LEGACY = "legacy"  # pre-existing field predating the canonical template
FIELD_SOURCES = (SOURCE_SCAN, SOURCE_INVENTORY, SOURCE_WORKFLOW, SOURCE_LEGACY)

# The scanner export's default visible columns. These names are fixed by the scanner, so the
# key AND the label are immutable - an admin may reorder or hide them, never rename them.
# Renaming would silently break app/ingestion/nessus_csv_parser.py's header matching.
DEFAULT_SCAN_FIELDS: list[tuple[str, str, str]] = [
    ("plugin_name", "Plugin Name", "text"),
    ("severity", "Severity", "text"),
    ("ip_address", "IP Address", "text"),
    ("protocol", "Protocol", "text"),
    ("port", "Port", "text"),
    ("exploit", "Exploit?", "text"),
    ("plugin_output", "Plugin Output", "text"),
    ("description", "Description", "text"),
    ("steps_to_remediate", "Steps to Remediate", "text"),
    ("vulnerability_priority_rating", "Vulnerability Priority Rating", "number"),
    ("cvss_v2_base_score", "CVSS V2 Base Score", "number"),
    ("cvss_v3_base_score", "CVSS V3 Base Score", "number"),
    ("cvss_v2_temporal_score", "CVSS V2 Temporal Score", "number"),
    ("cvss_v3_temporal_score", "CVSS V3 Temporal Score", "number"),
    ("cvss_v2_vector", "CVSS V2 Vector", "text"),
    ("cvss_v3_vector", "CVSS V3 Vector", "text"),
    ("cpe", "CPE", "text"),
    ("cve", "CVE", "text"),
    ("exploit_ease", "Exploit Ease", "text"),
]

# Inventory defaults. Unlike the scan set these are a STARTING POINT, not a fixed contract:
# every inventory upload remaps its own columns onto these keys, and an admin adds more
# fields here as their inventory grows. node_type is also a system field because grouping
# and node-criticality both key off it.
DEFAULT_INVENTORY_FIELDS: list[tuple[str, str, str]] = [
    ("domain_name", "Domain Name", "text"),
    ("node_name", "Node Name", "text"),
    ("node_type", "Node Type/NE Type", "text"),
    ("msp", "MSP", "text"),
    ("hardware_make_oem", "Hardware Make/OEM", "text"),
    ("oem_application", "OEM (Application)", "text"),
]

# Platform-managed workflow state - neither scanned nor imported.
DEFAULT_WORKFLOW_FIELDS: list[tuple[str, str, str]] = [
    ("lob", "Line of Business", "text"),
    ("owner", "Owner", "text"),
    ("status", "Status", "select"),
    ("solution_status", "Solution Status", "select"),
]


class VulnFieldDefinition(Base):
    """Admin-editable template describing which fields a vulnerability record carries.

    node_type/lob/owner/status/solution_status are system fields (is_system=True): their
    `options` are editable but the field itself can't be deleted or renamed, since dedup
    and the API schema depend on the key. Anything else is a free-form custom field stored
    in vulnerability_group.custom_fields under its field_key.
    """

    __tablename__ = "vuln_field_definition"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    field_key: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    label: Mapped[str] = mapped_column(String(128))
    field_type: Mapped[str] = mapped_column(String(32))  # text|select|multiselect|number|date
    # scan | inventory | workflow | legacy - see the SOURCE_* constants above. Drives both
    # what the UI says about a field's provenance and whether it can be renamed: scan fields
    # carry the scanner's own column names and are immutable.
    source: Mapped[str] = mapped_column(String(16), default=SOURCE_INVENTORY, index=True)
    options: Mapped[list] = mapped_column(JSONB, default=list)  # list[str] for select types
    is_required: Mapped[bool] = mapped_column(Boolean, default=False)
    is_system: Mapped[bool] = mapped_column(Boolean, default=False)
    sort_order: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
