"""Remediation tracking: vendor follow-up, closure reason and exception (SOD) columns on
vulnerability_group, and the vuln_event log. Additive.

Revision ID: 0032
Revises: 0031
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0032"
down_revision = "0031"
branch_labels = None
depends_on = None

_COLUMNS = (
    sa.Column("vendor_name", sa.String(255), nullable=True),
    sa.Column("vendor_case_ref", sa.String(255), nullable=True),
    sa.Column("next_followup_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("last_followup_at", sa.DateTime(timezone=True), nullable=True),
    sa.Column("followup_count", sa.Integer(), nullable=False, server_default="0"),
    sa.Column("closed_reason", sa.String(32), nullable=True),
    sa.Column("exception_ref", sa.String(128), nullable=True),
    sa.Column("exception_reason", sa.Text(), nullable=True),
    sa.Column("exception_approver", sa.String(255), nullable=True),
    sa.Column("exception_expires_at", sa.DateTime(timezone=True), nullable=True),
)


def upgrade() -> None:
    for column in _COLUMNS:
        op.add_column("vulnerability_group", column.copy())
    op.create_table(
        "vuln_event",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "vulnerability_group_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("vulnerability_group.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("kind", sa.String(24), nullable=False),
        sa.Column("detail", sa.Text(), nullable=False),
        sa.Column("actor", sa.String(64), nullable=False, server_default="user"),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )
    op.create_index("ix_vuln_event_group", "vuln_event", ["vulnerability_group_id"])
    op.create_index("ix_vuln_event_created_at", "vuln_event", ["created_at"])


def downgrade() -> None:
    op.drop_table("vuln_event")
    for column in _COLUMNS:
        op.drop_column("vulnerability_group", column.name)
