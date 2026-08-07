"""Per-CVE exploitation evidence on sandbox_vuln, so the UI can attribute each feed/reference to
the specific CVE it came from instead of showing one union across the whole (often multi-CVE)
finding. Additive JSONB column.

Revision ID: 0029
Revises: 0028
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0029"
down_revision = "0028"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "sandbox_vuln",
        sa.Column(
            "cve_evidence",
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )


def downgrade() -> None:
    op.drop_column("sandbox_vuln", "cve_evidence")
