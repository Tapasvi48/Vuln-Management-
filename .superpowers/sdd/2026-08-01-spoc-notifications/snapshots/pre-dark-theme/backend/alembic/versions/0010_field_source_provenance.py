"""vuln_field_definition.source + canonical scan/inventory template

Splits the template by provenance. The scanner export's default columns become fixed,
non-renameable `scan` fields; the inventory defaults become `inventory` fields that each
upload remaps onto. Everything already present that is not part of the canonical set is
demoted to `legacy` rather than deleted - several existing fields (ageing, closure dates,
action plan) look like live VA workflow, and dropping them would destroy configuration this
migration has no way to reconstruct. Purging them is a deliberate admin action, not a
migration side effect.

Note the two different OEM facts this finally separates:
  * hardware_make_oem  "Hardware Make/OEM" - the equipment vendor, from INVENTORY
                        (Ciena, Ericsson, Cisco, Huawei, ...)
  * oem_application    "OEM (Application)" - the application OEM, from INVENTORY
  * vulnerability_group.oem_vendor - a SOFTWARE vendor regex-parsed out of the scan's CPE
                        string by app/ingestion/normalizer.py (openbsd, ntp, jquery). Not a
                        template field, and not the same thing as either of the above.

Revision ID: 0010
Revises: 0009
Create Date: 2026-07-30

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0010"
down_revision: Union[str, None] = "0009"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SCAN_FIELDS = [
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

INVENTORY_FIELDS = [
    ("domain_name", "Domain Name", "text"),
    ("node_name", "Node Name", "text"),
    ("node_type", "Node Type/NE Type", "text"),
    ("msp", "MSP", "text"),
    ("hardware_make_oem", "Hardware Make/OEM", "text"),
    ("oem_application", "OEM (Application)", "text"),
]

WORKFLOW_FIELDS = [
    ("lob", "Line of Business", "text"),
    ("owner", "Owner", "text"),
    ("status", "Status", "select"),
    ("solution_status", "Solution Status", "select"),
]

# Load-bearing keys: grouping, node criticality and the API schema all depend on these, so
# they are is_system regardless of which source they come from.
SYSTEM_KEYS = {"node_type", "lob", "owner", "status", "solution_status"}


def upgrade() -> None:
    op.add_column(
        "vuln_field_definition",
        sa.Column("source", sa.String(length=16), nullable=False, server_default="legacy"),
    )
    op.create_index(
        "ix_vuln_field_definition_source", "vuln_field_definition", ["source"]
    )

    conn = op.get_bind()

    def seed(rows, source, start_order):
        for offset, (key, label, ftype) in enumerate(rows):
            is_system = key in SYSTEM_KEYS
            # Upsert on field_key: an existing row (e.g. node_type from a prior inventory
            # upload) is retagged and relabelled in place rather than duplicated, which the
            # unique index on field_key would reject anyway.
            conn.execute(
                sa.text(
                    """
                    INSERT INTO vuln_field_definition
                        (id, field_key, label, field_type, options, is_required, is_system,
                         source, sort_order)
                    VALUES
                        (gen_random_uuid(), :key, :label, :ftype, '[]'::jsonb, false,
                         :is_system, :source, :sort_order)
                    ON CONFLICT (field_key) DO UPDATE SET
                        label = EXCLUDED.label,
                        field_type = EXCLUDED.field_type,
                        is_system = EXCLUDED.is_system,
                        source = EXCLUDED.source,
                        sort_order = EXCLUDED.sort_order
                    """
                ),
                {
                    "key": key,
                    "label": label,
                    "ftype": ftype,
                    "is_system": is_system,
                    "source": source,
                    "sort_order": start_order + offset,
                },
            )

    # Order groups the Template Settings page reads top to bottom: scan, then inventory,
    # then workflow, leaving a gap before legacy.
    seed(SCAN_FIELDS, "scan", 0)
    seed(INVENTORY_FIELDS, "inventory", 100)
    seed(WORKFLOW_FIELDS, "workflow", 200)

    # Anything not in the canonical set keeps its data and its definition but is demoted, so
    # the UI can show it under "Legacy" for an admin to keep, retag or delete deliberately.
    conn.execute(
        sa.text(
            """
            UPDATE vuln_field_definition
               SET source = 'legacy', sort_order = 300
             WHERE field_key NOT IN :keys
            """
        ).bindparams(
            sa.bindparam(
                "keys",
                value=tuple(
                    k for k, _, _ in SCAN_FIELDS + INVENTORY_FIELDS + WORKFLOW_FIELDS
                ),
                expanding=True,
            )
        )
    )


def downgrade() -> None:
    op.drop_index("ix_vuln_field_definition_source", table_name="vuln_field_definition")
    op.drop_column("vuln_field_definition", "source")
