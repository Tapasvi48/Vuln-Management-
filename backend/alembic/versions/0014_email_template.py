"""email_template

Creates the email_template table - a digest subject/body plus the vulnerability scope it
covers, sharing the scope representation with Contact.

Revision ID: 0014
Revises: 0013
Create Date: 2026-08-02

"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0014"
down_revision: str | None = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "email_template",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("subject", sa.String(512), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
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
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )


def downgrade() -> None:
    op.drop_table("email_template")
