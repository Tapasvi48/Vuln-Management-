"""vulnerability_group.resolved_at

Adds a nullable timestamp set when solution_status flips to "resolved", so the
dashboard's "remediated in last 7 days" count reflects when work was actually done
rather than when the group was first seen.

Revision ID: 0012
Revises: 0011
Create Date: 2026-08-02

"""

import sqlalchemy as sa
from alembic import op

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "vulnerability_group",
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("vulnerability_group", "resolved_at")
