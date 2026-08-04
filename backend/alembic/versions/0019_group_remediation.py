"""group_remediation

Store AI-generated remediation per vulnerability group: whether a fix exists for the exact
product version observed, the fixed version, ordered steps and caveats.

Generated on demand rather than during scoring - it is one LLM call per group, and unlike
the priority rationale it is only wanted for the findings an operator is about to act on.

Revision ID: 0019
Revises: 0018
Create Date: 2026-08-02

"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0019"
down_revision: str | None = "0018"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "vulnerability_group",
        sa.Column(
            "remediation",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default="{}",
        ),
    )
    op.add_column(
        "vulnerability_group",
        sa.Column("remediation_generated_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("vulnerability_group", "remediation_generated_at")
    op.drop_column("vulnerability_group", "remediation")
