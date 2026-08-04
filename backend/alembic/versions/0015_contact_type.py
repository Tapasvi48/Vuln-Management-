"""contact_type

Creates the contact_type table - configurable labels a contact can carry (OEM, SPOC,
Account Manager, ...). Seeded with the platform's built-in types. Also links contact rows
to a type via contact_type_id (kept nullable so existing contacts stay valid).

Revision ID: 0015
Revises: 0014
Create Date: 2026-08-02

"""

import uuid

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0015"
down_revision: str | None = "0014"
branch_labels = None
depends_on = None


def _seed_builtin_types() -> None:
    builtin = [
        ("primary", "Primary", "lob"),
        ("secondary", "Secondary", "lob"),
        ("escalation", "Escalation", "lob"),
        ("oem", "OEM", "oem"),
        ("spoc", "SPOC", "oem"),
        ("vendor_support", "Vendor Support", "oem"),
        ("account_manager", "Account Manager", "oem"),
    ]
    conn = op.get_bind()
    for key, label, scope in builtin:
        conn.execute(
            sa.text(
                "INSERT INTO contact_type (id, key, label, scope, is_builtin, created_at) "
                "VALUES (:id, :key, :label, :scope, true, now()) "
                "ON CONFLICT (key) DO NOTHING"
            ),
            {"id": str(uuid.uuid4()), "key": key, "label": label, "scope": scope},
        )


def upgrade() -> None:
    op.create_table(
        "contact_type",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("key", sa.String(64), nullable=False),
        sa.Column("label", sa.String(128), nullable=False),
        sa.Column("scope", sa.String(16), nullable=False, server_default="lob"),
        sa.Column("is_builtin", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_unique_constraint("uq_contact_type_key", "contact_type", ["key"])

    op.add_column(
        "contact",
        sa.Column(
            "contact_type_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("contact_type.id"),
            nullable=True,
        ),
    )

    _seed_builtin_types()


def downgrade() -> None:
    op.drop_column("contact", "contact_type_id")
    op.drop_table("contact_type")
