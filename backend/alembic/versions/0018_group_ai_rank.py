"""group_ai_rank

Persist the batch AI ranking as a per-vulnerability remark: remediation-order position
(ai_rank, 1 = fix first) and the AI's one-line rationale for it (ai_rank_rationale). Written
by the Prioritization Test run and the "Reprioritize selected (rank)" batch path so every
vulnerability carries a visible "why this rank / why this risk score" remark.

Revision ID: 0018
Revises: 0017
Create Date: 2026-08-02

"""

import sqlalchemy as sa
from alembic import op

revision: str = "0018"
down_revision: str | None = "0017"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("vulnerability_group", sa.Column("ai_rank", sa.Integer(), nullable=True))
    op.add_column("vulnerability_group", sa.Column("ai_rank_rationale", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("vulnerability_group", "ai_rank_rationale")
    op.drop_column("vulnerability_group", "ai_rank")
