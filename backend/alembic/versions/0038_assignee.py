"""vulnerability_group.assignee - who is working on it (person or team), for tracking.

Revision ID: 0038
Revises: 0037
"""

import sqlalchemy as sa
from alembic import op

revision = "0038"
down_revision = "0037"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("vulnerability_group", sa.Column("assignee", sa.String(255), nullable=True))
    op.create_index("ix_vulnerability_group_assignee", "vulnerability_group", ["assignee"])


def downgrade() -> None:
    op.drop_index("ix_vulnerability_group_assignee", table_name="vulnerability_group")
    op.drop_column("vulnerability_group", "assignee")
