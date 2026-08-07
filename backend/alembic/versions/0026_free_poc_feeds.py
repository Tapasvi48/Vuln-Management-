"""Free PoC feeds: NVD "Exploit"-tagged references + PoC-in-GitHub cache.

Additive. Adds a weak-exploit-evidence column on cve_enrichment (NVD reference URLs tagged
"Exploit"), a per-CVE PoC-in-GitHub check cache, and a persisted nvd_poc signal on sandbox_vuln
so the sandbox's two-phase assessment can rebuild Signals without re-hitting feeds.

Revision ID: 0026
Revises: 0025
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0026"
down_revision = "0025"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "cve_enrichment",
        sa.Column("exploit_references", postgresql.JSONB, nullable=False, server_default="[]"),
    )
    op.add_column("sandbox_vuln", sa.Column("nvd_poc", sa.Boolean, nullable=False, server_default="false"))
    op.create_table(
        "poc_github_cache",
        sa.Column("cve_id", sa.String(32), primary_key=True),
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
    op.drop_table("poc_github_cache")
    op.drop_column("sandbox_vuln", "nvd_poc")
    op.drop_column("cve_enrichment", "exploit_references")
