"""host_asset.criticality + SOP severity override on findings

Adds a per-asset criticality column so analysts can flag high-value hosts on the
inventory table, and stores the SOP severity override applied at ingestion time on
each normalized finding (rule name, the override flag and the pre-SOP severity) so
the Raw findings table can badge findings whose scanner severity was changed.

Revision ID: 0016
Revises: 0015
Create Date: 2026-08-02

"""

import sqlalchemy as sa
from alembic import op

revision: str = "0016"
down_revision: str | None = "0015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "host_asset",
        sa.Column("criticality", sa.String(length=16), nullable=True),
    )
    op.add_column(
        "normalized_finding",
        sa.Column("sop_rule_name", sa.String(length=255), nullable=True),
    )
    op.add_column(
        "normalized_finding",
        sa.Column(
            "severity_overridden",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )
    op.add_column(
        "normalized_finding",
        sa.Column("original_normalized_severity", sa.String(length=16), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("normalized_finding", "original_normalized_severity")
    op.drop_column("normalized_finding", "severity_overridden")
    op.drop_column("normalized_finding", "sop_rule_name")
    op.drop_column("host_asset", "criticality")
