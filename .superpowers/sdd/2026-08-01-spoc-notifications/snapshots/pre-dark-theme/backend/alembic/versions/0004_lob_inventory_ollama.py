"""lines of business, inventory imports, app settings, scan lob_id

Revision ID: 0004
Revises: 0003
Create Date: 2026-07-29

"""
import uuid
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004"
down_revision: Union[str, None] = "0003"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Predefined LOBs seeded on migration; admins add more via /api/lobs.
DEFAULT_LOBS = [
    ("Corporate IT", "Enterprise IT servers, workstations and infrastructure"),
    ("Manufacturing / OT", "Operational technology and plant floor systems"),
    ("Retail", "Store and point-of-sale systems"),
    ("Cloud / Infrastructure", "Cloud-hosted infrastructure and platform services"),
]


def upgrade() -> None:
    op.create_table(
        "line_of_business",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(128), nullable=False, unique=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("sort_order", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )
    op.create_index("ix_line_of_business_name", "line_of_business", ["name"])

    op.add_column(
        "scan_import",
        sa.Column(
            "lob_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("line_of_business.id"),
            nullable=True,
        ),
    )
    op.create_index("ix_scan_import_lob_id", "scan_import", ["lob_id"])

    op.create_table(
        "inventory_import",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "lob_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("line_of_business.id"),
            nullable=False,
        ),
        sa.Column("filename", sa.String(512), nullable=False),
        sa.Column("file_format", sa.String(16), nullable=False),
        sa.Column("storage_path", sa.String(1024), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="awaiting_mapping"),
        sa.Column("detected_columns", postgresql.JSONB(), nullable=False, server_default="[]"),
        sa.Column("column_mapping", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("row_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("matched_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("unmatched_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column(
            "uploaded_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )
    op.create_index("ix_inventory_import_lob_id", "inventory_import", ["lob_id"])

    op.create_table(
        "inventory_record",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "inventory_import_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("inventory_import.id"),
            nullable=False,
        ),
        sa.Column("host_identifier", sa.String(512), nullable=True),
        sa.Column(
            "matched_host_asset_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("host_asset.id"),
            nullable=True,
        ),
        sa.Column("row", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("mapped_fields", postgresql.JSONB(), nullable=False, server_default="{}"),
    )
    op.create_index(
        "ix_inventory_record_import_id", "inventory_record", ["inventory_import_id"]
    )

    op.create_table(
        "app_setting",
        sa.Column("key", sa.String(64), primary_key=True),
        sa.Column("value", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )

    lob_table = sa.table(
        "line_of_business",
        sa.column("id", postgresql.UUID(as_uuid=True)),
        sa.column("name", sa.String),
        sa.column("description", sa.Text),
        sa.column("is_active", sa.Boolean),
        sa.column("sort_order", sa.Integer),
    )
    op.bulk_insert(
        lob_table,
        [
            {
                "id": uuid.uuid4(),
                "name": name,
                "description": description,
                "is_active": True,
                "sort_order": idx,
            }
            for idx, (name, description) in enumerate(DEFAULT_LOBS)
        ],
    )

    app_setting = sa.table(
        "app_setting",
        sa.column("key", sa.String),
        sa.column("value", postgresql.JSONB),
    )
    op.bulk_insert(
        app_setting,
        [{"key": "ai_provider", "value": "ollama"}],
    )


def downgrade() -> None:
    op.drop_table("app_setting")
    op.drop_index("ix_inventory_record_import_id", table_name="inventory_record")
    op.drop_table("inventory_record")
    op.drop_index("ix_inventory_import_lob_id", table_name="inventory_import")
    op.drop_table("inventory_import")
    op.drop_index("ix_scan_import_lob_id", table_name="scan_import")
    op.drop_column("scan_import", "lob_id")
    op.drop_index("ix_line_of_business_name", table_name="line_of_business")
    op.drop_table("line_of_business")
