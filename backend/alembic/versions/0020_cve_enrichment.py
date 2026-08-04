"""cve_enrichment

NVD 2.0 CVE metadata cache (authoritative CVSS v3.1 + CWE weakness classes), plus a cwe_ids
column on vulnerability_group so findings can be grouped and reported by weakness class. The
cache is keyed by CVE; the group column is the per-group union of its CVEs' CWEs, written by
the prioritization pipeline so a query never has to fan out through the cache at read time.

Revision ID: 0020
Revises: 0019
Create Date: 2026-08-04

"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0020"
down_revision: str | None = "0019"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "cve_enrichment",
        sa.Column("cve_id", sa.String(32), primary_key=True),
        sa.Column("cvss_v3_score", sa.Float(), nullable=True),
        sa.Column("cvss_v3_vector", sa.String(128), nullable=True),
        sa.Column(
            "cwe_ids",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default="[]",
            nullable=False,
        ),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.add_column(
        "vulnerability_group",
        sa.Column(
            "cwe_ids",
            postgresql.ARRAY(sa.String()),
            server_default="{}",
            nullable=False,
        ),
    )


def downgrade() -> None:
    op.drop_column("vulnerability_group", "cwe_ids")
    op.drop_table("cve_enrichment")
