"""contact

Creates the contact table - a person who should receive vulnerability digests, with the
same scope representation (scope_mode / scope_lob_id / scope_filters) EmailTemplate uses.

Revision ID: 0013
Revises: 0012
Create Date: 2026-08-02

"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0013"
down_revision: str | None = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "contact",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("email", sa.String(255), nullable=False),
        sa.Column("role", sa.String(64), nullable=True),
        sa.Column(
            "lob_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("line_of_business.id"),
            nullable=True,
        ),
        sa.Column("scope_mode", sa.String(16), nullable=False, server_default="lob"),
        sa.Column(
            "scope_lob_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("line_of_business.id"),
            nullable=True,
        ),
        sa.Column(
            "scope_filters",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_index("ix_contact_lob_id", "contact", ["lob_id"])


def downgrade() -> None:
    op.drop_index("ix_contact_lob_id", table_name="contact")
    op.drop_table("contact")
