"""Jira linkage columns on remediation_ticket. Additive.

Revision ID: 0025
Revises: 0024
"""

import sqlalchemy as sa
from alembic import op

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("remediation_ticket", sa.Column("jira_issue_key", sa.String(32), nullable=True))
    op.add_column("remediation_ticket", sa.Column("jira_issue_url", sa.String(512), nullable=True))
    op.add_column("remediation_ticket", sa.Column("jira_last_status", sa.String(128), nullable=True))
    op.create_index(
        "ix_remediation_ticket_jira_issue_key", "remediation_ticket", ["jira_issue_key"], unique=False
    )
    # One Jira issue is ever linked to one ticket. Partial unique index: unlinked tickets
    # (NULL) must not collide with each other.
    op.create_index(
        "uq_remediation_ticket_jira_key",
        "remediation_ticket",
        ["jira_issue_key"],
        unique=True,
        postgresql_where=sa.text("jira_issue_key IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("uq_remediation_ticket_jira_key", table_name="remediation_ticket")
    op.drop_index("ix_remediation_ticket_jira_issue_key", table_name="remediation_ticket")
    op.drop_column("remediation_ticket", "jira_last_status")
    op.drop_column("remediation_ticket", "jira_issue_url")
    op.drop_column("remediation_ticket", "jira_issue_key")
