"""Remediation tickets: ticket, ticket_vulnerability, ticket_event.

Revision ID: 0039
Revises: 0038
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0039"
down_revision = "0038"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ticket",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("number", sa.Integer, nullable=False, unique=True),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="open"),
        sa.Column("priority", sa.String(16)),
        sa.Column("assignee", sa.String(255)),
        sa.Column("due_date", sa.Date),
        sa.Column("lob", sa.String(128)),
        sa.Column("notes", sa.Text),
        sa.Column("external_ref", sa.String(128)),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("resolved_at", sa.DateTime(timezone=True)),
        sa.Column("verified_at", sa.DateTime(timezone=True)),
    )
    for col in ("number", "status", "priority", "assignee", "lob"):
        op.create_index(f"ix_ticket_{col}", "ticket", [col])
    op.create_table(
        "ticket_vulnerability",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("ticket_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("ticket.id", ondelete="CASCADE"), nullable=False),
        sa.Column("vulnerability_group_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("vulnerability_group.id", ondelete="CASCADE"), nullable=False),
        sa.UniqueConstraint("ticket_id", "vulnerability_group_id", name="uq_ticket_vuln"),
    )
    op.create_index("ix_ticket_vulnerability_ticket_id", "ticket_vulnerability", ["ticket_id"])
    op.create_index("ix_ticket_vulnerability_group", "ticket_vulnerability", ["vulnerability_group_id"])
    op.create_table(
        "ticket_event",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("ticket_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("ticket.id", ondelete="CASCADE"), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("detail", sa.Text, nullable=False),
        sa.Column("actor", sa.String(64), nullable=False, server_default="user"),
        sa.Column("at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_ticket_event_ticket_id", "ticket_event", ["ticket_id"])
    op.create_index("ix_ticket_event_at", "ticket_event", ["at"])


def downgrade() -> None:
    op.drop_table("ticket_event")
    op.drop_table("ticket_vulnerability")
    op.drop_table("ticket")
