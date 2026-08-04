"""raw_finding extra fields (mac_address, vpr_score, exploit_available) + group exploit_sources

Revision ID: 0006
Revises: 0005
Create Date: 2026-07-29

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006"
down_revision: Union[str, None] = "0005"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("raw_finding", sa.Column("mac_address", sa.String(64), nullable=True))
    op.add_column("raw_finding", sa.Column("vpr_score", sa.Float(), nullable=True))
    op.add_column("raw_finding", sa.Column("exploit_available", sa.Boolean(), nullable=True))

    op.add_column(
        "vulnerability_group",
        sa.Column(
            "exploit_sources",
            postgresql.ARRAY(sa.String()),
            nullable=False,
            server_default="{}",
        ),
    )


def downgrade() -> None:
    op.drop_column("vulnerability_group", "exploit_sources")
    op.drop_column("raw_finding", "exploit_available")
    op.drop_column("raw_finding", "vpr_score")
    op.drop_column("raw_finding", "mac_address")
