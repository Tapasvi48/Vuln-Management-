"""Remediation ticketing tables + seeded status options. Additive.

Revision ID: 0022
Revises: 0021
"""

import uuid

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None

_SEED = [
    ("acknowledged", "Acknowledged", None, 10),
    ("in_progress", "In progress", None, 20),
    ("solution_available", "Solution available", "solution_available", 30),
    ("resolved", "Resolved", "resolved", 40),
    ("no_solution", "No solution / can't fix", "solution_not_available", 50),
]


def upgrade() -> None:
    op.create_table(
        "remediation_ticket",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("vulnerability_group_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("vulnerability_group.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("contact_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("contact.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("current_status_key", sa.String(64), nullable=False, server_default="acknowledged"),
        sa.Column("last_status_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("first_sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reminder_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("vulnerability_group_id", "contact_id", name="uq_remticket_vuln_contact"),
    )
    op.create_table(
        "ticket_status_option",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("key", sa.String(64), nullable=False, unique=True),
        sa.Column("label", sa.String(128), nullable=False),
        sa.Column("maps_to_solution_status", sa.String(32), nullable=True),
        sa.Column("resets_aging", sa.Boolean, nullable=False, server_default=sa.true()),
        sa.Column("sort_order", sa.Integer, nullable=False, server_default="0"),
        sa.Column("is_active", sa.Boolean, nullable=False, server_default=sa.true()),
    )
    op.create_table(
        "ticket_status_history",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("ticket_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("remediation_ticket.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("from_status_key", sa.String(64), nullable=True),
        sa.Column("to_status_key", sa.String(64), nullable=False),
        sa.Column("remark", sa.Text, nullable=True),
        sa.Column("channel", sa.String(16), nullable=False),
        sa.Column("source_detail", sa.String(255), nullable=True),
        sa.Column("applied_by", sa.String(255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_table(
        "remediation_mail_ingest",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("message_id", sa.String(512), nullable=False, unique=True, index=True),
        sa.Column("from_address", sa.String(255), nullable=False),
        sa.Column("matched_contact_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("matched_ticket_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("parsed_status_key", sa.String(64), nullable=True),
        sa.Column("ai_summary", sa.Text, nullable=True),
        sa.Column("outcome", sa.String(24), nullable=False),
        sa.Column("raw_ref", sa.String(512), nullable=True),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("processed_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    options = sa.table(
        "ticket_status_option",
        sa.column("id", postgresql.UUID(as_uuid=True)), sa.column("key", sa.String),
        sa.column("label", sa.String), sa.column("maps_to_solution_status", sa.String),
        sa.column("sort_order", sa.Integer),
    )
    op.bulk_insert(options, [
        {"id": uuid.uuid4(), "key": k, "label": lbl, "maps_to_solution_status": m, "sort_order": s}
        for (k, lbl, m, s) in _SEED])


def downgrade() -> None:
    for tbl in ("remediation_mail_ingest", "ticket_status_history", "ticket_status_option", "remediation_ticket"):
        op.drop_table(tbl)
