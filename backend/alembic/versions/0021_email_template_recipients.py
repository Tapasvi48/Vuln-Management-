"""email_template recipients

Adds explicit To/Cc recipient lists to email_template. A digest now sends to exactly the
chosen contacts (To addressed, Cc copied) instead of auto-deriving every contact of the LOB.

Revision ID: 0021
Revises: 0020
Create Date: 2026-08-04

"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0021"
down_revision: str | None = "0020"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "email_template",
        sa.Column(
            "to_contact_ids",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )
    op.add_column(
        "email_template",
        sa.Column(
            "cc_contact_ids",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )


def downgrade() -> None:
    op.drop_column("email_template", "cc_contact_ids")
    op.drop_column("email_template", "to_contact_ids")
