"""CIRCL reference cache + evidence-cluster count.

Additive. Adds a keyless CIRCL per-CVE reference-list cache (advisory/PoC URLs for CVEs the
bulk feeds miss) and a persisted evidence_cve_count on sandbox_vuln so the sandbox's second
phase can apply the evidence_cluster_boost scoring option without re-hitting feeds.

Revision ID: 0027
Revises: 0026
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0027"
down_revision = "0026"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "sandbox_vuln",
        sa.Column("evidence_cve_count", sa.Integer, nullable=False, server_default="0"),
    )
    op.create_table(
        "circl_cache",
        sa.Column("cve_id", sa.String(32), primary_key=True),
        sa.Column(
            "references",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    )


def downgrade() -> None:
    op.drop_table("circl_cache")
    op.drop_column("sandbox_vuln", "evidence_cve_count")
