"""Shared per-(CVE, source) PoC-reference cache for the trickest/cve, Sploitus and AttackerKB
layers. Additive - one table, negative-cached on a TTL like poc_github_cache.

Revision ID: 0028
Revises: 0027
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0028"
down_revision = "0027"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "poc_ref_cache",
        sa.Column("cve_id", sa.String(32), primary_key=True),
        sa.Column("source", sa.String(32), primary_key=True),
        sa.Column("found", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("urls", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    )


def downgrade() -> None:
    op.drop_table("poc_ref_cache")
