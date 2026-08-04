"""intel_lookup

Cumulative per-feed lookup telemetry: one row per (source, CVE) the scoring pipeline has
searched, with whether that feed had a match (hit) or not (miss). Powers the "unique CVEs
searched / hits / misses" coverage shown on the intel-feed table.

Revision ID: 0017
Revises: 0016
Create Date: 2026-08-02

"""

import sqlalchemy as sa
from alembic import op

revision: str = "0017"
down_revision: str | None = "0016"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "intel_lookup",
        sa.Column("source_id", sa.String(32), primary_key=True),
        sa.Column("cve_id", sa.String(32), primary_key=True),
        sa.Column("hit", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )


def downgrade() -> None:
    op.drop_table("intel_lookup")
