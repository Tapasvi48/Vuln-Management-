"""scan_import.policy_name - the scan policy a result was produced with, so a narrow scan
(discovery, compliance, a single plugin family) cannot close findings a full scan made.

Revision ID: 0034
Revises: 0033
"""

import sqlalchemy as sa
from alembic import op

revision = "0034"
down_revision = "0033"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scan_import", sa.Column("policy_name", sa.String(255), nullable=True))


def downgrade() -> None:
    op.drop_column("scan_import", "policy_name")
