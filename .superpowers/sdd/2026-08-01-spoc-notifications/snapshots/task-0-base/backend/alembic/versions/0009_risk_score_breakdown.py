"""vulnerability_group.risk_score + score_breakdown

Persists the deterministic weighted score (app/prioritization/scoring.py) so the UI can sort
the whole estate on it without recomputing, and stores the per-signal breakdown behind it so a
group's detail view can show why it scored what it did.

Revision ID: 0009
Revises: 0008
Create Date: 2026-07-30

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0009"
down_revision: Union[str, None] = "0008"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "vulnerability_group", sa.Column("risk_score", sa.Float(), nullable=True)
    )
    op.add_column(
        "vulnerability_group",
        sa.Column(
            "score_breakdown",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default="{}",
        ),
    )
    # Ranking sorts on this descending across every group in a LOB - without an index that is a
    # full scan on a table holding ~7k groups per LOB.
    op.create_index(
        "ix_vulnerability_group_risk_score", "vulnerability_group", ["risk_score"]
    )


def downgrade() -> None:
    op.drop_index("ix_vulnerability_group_risk_score", table_name="vulnerability_group")
    op.drop_column("vulnerability_group", "score_breakdown")
    op.drop_column("vulnerability_group", "risk_score")
