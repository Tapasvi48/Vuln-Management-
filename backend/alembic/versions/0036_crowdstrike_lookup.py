"""crowdstrike_lookup: when each scan CVE was last asked of CrowdStrike, found or not.

Lets the incremental sync skip CVEs already looked up in the last day - including the ones
CrowdStrike does not know, which used to be asked again on every sync.

Revision ID: 0036
Revises: 0035
"""

import sqlalchemy as sa
from alembic import op

revision = "0036"
down_revision = "0035"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "crowdstrike_lookup",
        sa.Column("cve_id", sa.String(32), primary_key=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("found", sa.Boolean, nullable=False, server_default=sa.false()),
    )
    op.create_index("ix_crowdstrike_lookup_checked_at", "crowdstrike_lookup", ["checked_at"])


def downgrade() -> None:
    op.drop_index("ix_crowdstrike_lookup_checked_at", table_name="crowdstrike_lookup")
    op.drop_table("crowdstrike_lookup")
