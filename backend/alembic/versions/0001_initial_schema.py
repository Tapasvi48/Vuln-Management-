"""initial schema: scan_import, raw_finding, normalized_finding, host_asset

Revision ID: 0001
Revises:
Create Date: 2026-07-28

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "scan_import",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("filename", sa.String(512), nullable=False),
        sa.Column("file_format", sa.String(32), nullable=False),
        sa.Column("storage_path", sa.String(1024), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="pending"),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("finding_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("scan_timestamp", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "uploaded_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )

    op.create_table(
        "host_asset",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("host_key", sa.String(255), nullable=False, unique=True),
        sa.Column("host_ip", sa.String(64), nullable=True),
        sa.Column("host_fqdn", sa.String(255), nullable=True),
        sa.Column("netbios_name", sa.String(255), nullable=True),
        sa.Column("custom_fields", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column(
            "first_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "last_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )
    op.create_index("ix_host_asset_host_key", "host_asset", ["host_key"])

    op.create_table(
        "raw_finding",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "scan_import_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("scan_import.id"),
            nullable=False,
        ),
        sa.Column("host_ip", sa.String(64), nullable=True),
        sa.Column("host_fqdn", sa.String(255), nullable=True),
        sa.Column("netbios_name", sa.String(255), nullable=True),
        sa.Column("plugin_id", sa.String(64), nullable=False),
        sa.Column("plugin_name", sa.String(1024), nullable=False),
        sa.Column("severity", sa.Integer(), nullable=False),
        sa.Column("cvss_v2_score", sa.Float(), nullable=True),
        sa.Column("cvss_v3_score", sa.Float(), nullable=True),
        sa.Column(
            "cve_list", postgresql.ARRAY(sa.String()), nullable=False, server_default="{}"
        ),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("solution", sa.Text(), nullable=True),
        sa.Column("plugin_output", sa.Text(), nullable=True),
        sa.Column("raw_row", postgresql.JSONB(), nullable=False, server_default="{}"),
    )
    op.create_index("ix_raw_finding_scan_import_id", "raw_finding", ["scan_import_id"])
    op.create_index("ix_raw_finding_plugin_id", "raw_finding", ["plugin_id"])
    op.create_index(
        "ix_raw_finding_cve_list", "raw_finding", ["cve_list"], postgresql_using="gin"
    )

    op.create_table(
        "normalized_finding",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "raw_finding_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("raw_finding.id"),
            nullable=False,
            unique=True,
        ),
        sa.Column("vulnerability_name", sa.String(1024), nullable=False),
        sa.Column("normalized_severity", sa.String(16), nullable=False),
        sa.Column("cpe", sa.String(512), nullable=True),
        sa.Column("oem_vendor", sa.String(255), nullable=True),
        sa.Column("software_product", sa.String(255), nullable=True),
        sa.Column("software_version", sa.String(128), nullable=True),
        sa.Column("primary_cve", sa.String(32), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("normalized_finding")
    op.drop_index("ix_raw_finding_cve_list", table_name="raw_finding")
    op.drop_index("ix_raw_finding_plugin_id", table_name="raw_finding")
    op.drop_index("ix_raw_finding_scan_import_id", table_name="raw_finding")
    op.drop_table("raw_finding")
    op.drop_index("ix_host_asset_host_key", table_name="host_asset")
    op.drop_table("host_asset")
    op.drop_table("scan_import")
