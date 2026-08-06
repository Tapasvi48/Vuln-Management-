"""Sandbox two-phase enrichment + AI exploitability score.

Adds the columns needed to run CVE/feed enrichment as a first phase (without
re-hitting feeds during prioritization) and stores the AI's numeric
exploitability opinion (0-100) alongside the categorical assessment.

Revision ID: 0024
Revises: 0023
"""

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Phase two: cached signal flags so prioritization doesn't re-query feeds.
    op.add_column("sandbox_vuln", sa.Column("in_vulncheck_kev", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("sandbox_vuln", sa.Column("active_exploitation", sa.Boolean(), nullable=False, server_default=sa.false()))
    # AI numeric exploitability opinion + its coarse risk_score mirror.
    op.add_column("sandbox_vuln", sa.Column("ai_exploitability_score", sa.Float(), nullable=True))
    op.add_column("sandbox_vuln", sa.Column("ai_risk_score", sa.Integer(), nullable=True))


def downgrade() -> None:
    op.drop_column("sandbox_vuln", "ai_risk_score")
    op.drop_column("sandbox_vuln", "ai_exploitability_score")
    op.drop_column("sandbox_vuln", "active_exploitation")
    op.drop_column("sandbox_vuln", "in_vulncheck_kev")
