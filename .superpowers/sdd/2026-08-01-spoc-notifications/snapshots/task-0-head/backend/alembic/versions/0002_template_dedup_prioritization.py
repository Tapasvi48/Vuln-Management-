"""template fields, sop rules, vulnerability grouping, threat intel cache

Revision ID: 0002
Revises: 0001
Create Date: 2026-07-29

"""
import uuid
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002"
down_revision: Union[str, None] = "0001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

DEFAULT_NODE_TYPES = ["Server", "Workstation", "Network Device", "Database", "Firewall", "Unclassified"]
DEFAULT_LOBS = ["Unassigned"]
DEFAULT_STATUS_OPTIONS = ["open", "remediated", "risk_accepted"]
DEFAULT_SOLUTION_STATUS_OPTIONS = ["solution_available", "solution_not_available", "no_response"]


def upgrade() -> None:
    op.add_column("host_asset", sa.Column("node_type", sa.String(128), nullable=True))
    op.add_column("host_asset", sa.Column("lob", sa.String(128), nullable=True))
    op.add_column("host_asset", sa.Column("owner", sa.String(255), nullable=True))
    op.create_index("ix_host_asset_node_type", "host_asset", ["node_type"])
    op.create_index("ix_host_asset_lob", "host_asset", ["lob"])

    op.add_column(
        "raw_finding",
        sa.Column(
            "host_asset_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("host_asset.id"), nullable=True
        ),
    )
    op.create_index("ix_raw_finding_host_asset_id", "raw_finding", ["host_asset_id"])

    op.create_table(
        "vuln_field_definition",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("field_key", sa.String(64), nullable=False, unique=True),
        sa.Column("label", sa.String(128), nullable=False),
        sa.Column("field_type", sa.String(32), nullable=False),
        sa.Column("options", postgresql.JSONB(), nullable=False, server_default="[]"),
        sa.Column("is_required", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_system", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("sort_order", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )
    op.create_index("ix_vuln_field_definition_field_key", "vuln_field_definition", ["field_key"])

    op.create_table(
        "sop_rule",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("match_type", sa.String(32), nullable=False),
        sa.Column("match_value", sa.String(512), nullable=False),
        sa.Column("priority_bucket", sa.String(16), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("priority", sa.Integer(), nullable=False, server_default="100"),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )

    op.create_table(
        "vulnerability_group",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("dedup_key", sa.String(1024), nullable=False),
        sa.Column("group_key", sa.String(1088), nullable=False, unique=True),
        sa.Column("node_type", sa.String(128), nullable=False),
        sa.Column("vulnerability_name", sa.String(1024), nullable=False),
        sa.Column("oem_vendor", sa.String(255), nullable=True),
        sa.Column("software_product", sa.String(255), nullable=True),
        sa.Column("software_version", sa.String(128), nullable=True),
        sa.Column("lob", sa.String(128), nullable=False),
        sa.Column("owner", sa.String(255), nullable=True),
        sa.Column("max_severity", sa.String(16), nullable=False),
        sa.Column("max_cvss_v3", sa.Float(), nullable=True),
        sa.Column("max_cvss_v2", sa.Float(), nullable=True),
        sa.Column("cve_list", postgresql.ARRAY(sa.String()), nullable=False, server_default="{}"),
        sa.Column("epss_score", sa.Float(), nullable=True),
        sa.Column("is_kev", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("priority_bucket", sa.String(16), nullable=True),
        sa.Column("priority_source", sa.String(16), nullable=False, server_default="unscored"),
        sa.Column("priority_rationale", sa.Text(), nullable=True),
        sa.Column("tags", postgresql.ARRAY(sa.String()), nullable=False, server_default="{}"),
        sa.Column(
            "sop_rule_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("sop_rule.id"), nullable=True
        ),
        sa.Column("status", sa.String(24), nullable=False, server_default="open"),
        sa.Column("solution_status", sa.String(32), nullable=False, server_default="no_response"),
        sa.Column("custom_fields", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("host_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "first_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "last_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )
    op.create_index("ix_vulnerability_group_dedup_key", "vulnerability_group", ["dedup_key"])
    op.create_index("ix_vulnerability_group_group_key", "vulnerability_group", ["group_key"])
    op.create_index("ix_vulnerability_group_lob", "vulnerability_group", ["lob"])
    op.create_index("ix_vulnerability_group_owner", "vulnerability_group", ["owner"])
    op.create_index("ix_vulnerability_group_max_severity", "vulnerability_group", ["max_severity"])
    op.create_index(
        "ix_vulnerability_group_priority_bucket", "vulnerability_group", ["priority_bucket"]
    )
    op.create_index("ix_vulnerability_group_status", "vulnerability_group", ["status"])
    op.create_index(
        "ix_vulnerability_group_solution_status", "vulnerability_group", ["solution_status"]
    )

    op.create_table(
        "vulnerability_group_instance",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "vulnerability_group_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("vulnerability_group.id"),
            nullable=False,
        ),
        sa.Column(
            "normalized_finding_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("normalized_finding.id"),
            nullable=False,
            unique=True,
        ),
        sa.Column(
            "host_asset_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("host_asset.id"),
            nullable=False,
        ),
    )
    op.create_index(
        "ix_vulnerability_group_instance_group_id",
        "vulnerability_group_instance",
        ["vulnerability_group_id"],
    )
    op.create_index(
        "ix_vulnerability_group_instance_host_id",
        "vulnerability_group_instance",
        ["host_asset_id"],
    )

    op.create_table(
        "epss_cache",
        sa.Column("cve_id", sa.String(32), primary_key=True),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("percentile", sa.Float(), nullable=False),
        sa.Column(
            "fetched_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )

    op.create_table(
        "kev_entry",
        sa.Column("cve_id", sa.String(32), primary_key=True),
        sa.Column(
            "added_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )

    field_definition = sa.table(
        "vuln_field_definition",
        sa.column("id", postgresql.UUID(as_uuid=True)),
        sa.column("field_key", sa.String),
        sa.column("label", sa.String),
        sa.column("field_type", sa.String),
        sa.column("options", postgresql.JSONB),
        sa.column("is_required", sa.Boolean),
        sa.column("is_system", sa.Boolean),
        sa.column("sort_order", sa.Integer),
    )
    op.bulk_insert(
        field_definition,
        [
            {
                "id": uuid.uuid4(),
                "field_key": "node_type",
                "label": "Node Type",
                "field_type": "select",
                "options": DEFAULT_NODE_TYPES,
                "is_required": True,
                "is_system": True,
                "sort_order": 0,
            },
            {
                "id": uuid.uuid4(),
                "field_key": "lob",
                "label": "Line of Business",
                "field_type": "select",
                "options": DEFAULT_LOBS,
                "is_required": True,
                "is_system": True,
                "sort_order": 1,
            },
            {
                "id": uuid.uuid4(),
                "field_key": "owner",
                "label": "Owner",
                "field_type": "text",
                "options": [],
                "is_required": False,
                "is_system": True,
                "sort_order": 2,
            },
            {
                "id": uuid.uuid4(),
                "field_key": "status",
                "label": "Status",
                "field_type": "select",
                "options": DEFAULT_STATUS_OPTIONS,
                "is_required": True,
                "is_system": True,
                "sort_order": 3,
            },
            {
                "id": uuid.uuid4(),
                "field_key": "solution_status",
                "label": "Solution Status",
                "field_type": "select",
                "options": DEFAULT_SOLUTION_STATUS_OPTIONS,
                "is_required": True,
                "is_system": True,
                "sort_order": 4,
            },
        ],
    )


def downgrade() -> None:
    op.drop_table("kev_entry")
    op.drop_table("epss_cache")
    op.drop_index(
        "ix_vulnerability_group_instance_host_id", table_name="vulnerability_group_instance"
    )
    op.drop_index(
        "ix_vulnerability_group_instance_group_id", table_name="vulnerability_group_instance"
    )
    op.drop_table("vulnerability_group_instance")
    op.drop_index("ix_vulnerability_group_solution_status", table_name="vulnerability_group")
    op.drop_index("ix_vulnerability_group_status", table_name="vulnerability_group")
    op.drop_index("ix_vulnerability_group_priority_bucket", table_name="vulnerability_group")
    op.drop_index("ix_vulnerability_group_max_severity", table_name="vulnerability_group")
    op.drop_index("ix_vulnerability_group_owner", table_name="vulnerability_group")
    op.drop_index("ix_vulnerability_group_lob", table_name="vulnerability_group")
    op.drop_index("ix_vulnerability_group_group_key", table_name="vulnerability_group")
    op.drop_index("ix_vulnerability_group_dedup_key", table_name="vulnerability_group")
    op.drop_table("vulnerability_group")
    op.drop_table("sop_rule")
    op.drop_index("ix_vuln_field_definition_field_key", table_name="vuln_field_definition")
    op.drop_table("vuln_field_definition")
    op.drop_index("ix_raw_finding_host_asset_id", table_name="raw_finding")
    op.drop_column("raw_finding", "host_asset_id")
    op.drop_index("ix_host_asset_lob", table_name="host_asset")
    op.drop_index("ix_host_asset_node_type", table_name="host_asset")
    op.drop_column("host_asset", "owner")
    op.drop_column("host_asset", "lob")
    op.drop_column("host_asset", "node_type")
