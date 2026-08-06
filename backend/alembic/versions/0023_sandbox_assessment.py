"""Sandbox assessment tables. Additive.

Revision ID: 0023
Revises: 0022
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "sandbox_batch",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="uploaded"),
        sa.Column("total", sa.Integer, nullable=False, server_default="0"),
        sa.Column("done_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("error_message", sa.Text, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_table(
        "sandbox_vuln",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("batch_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("sandbox_batch.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("host_name", sa.String(255), nullable=True),
        sa.Column("node_type", sa.String(128), nullable=False, server_default=""),
        sa.Column("vulnerability_name", sa.String(1024), nullable=False),
        sa.Column("reporter_severity", sa.String(32), nullable=True),
        sa.Column("reporter_risk", sa.String(64), nullable=True),
        sa.Column("closure_action_plan", sa.Text, nullable=True),
        sa.Column("timeline", sa.String(128), nullable=True),
        sa.Column("cve_list", sa.ARRAY(sa.String), nullable=False, server_default="{}"),
        sa.Column("resolution_source", sa.String(16), nullable=True),
        sa.Column("max_cvss_v3", sa.Float, nullable=True),
        sa.Column("cwe_ids", sa.ARRAY(sa.String), nullable=False, server_default="{}"),
        sa.Column("epss_score", sa.Float, nullable=True),
        sa.Column("is_kev", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("exploit_sources", sa.ARRAY(sa.String), nullable=False, server_default="{}"),
        sa.Column("exploit_links", postgresql.JSONB, nullable=False, server_default="{}"),
        sa.Column("risk_score", sa.Float, nullable=True),
        sa.Column("score_breakdown", postgresql.JSONB, nullable=False, server_default="{}"),
        sa.Column("priority_bucket", sa.String(16), nullable=True),
        sa.Column("ai_exploitation_assessment", sa.String(32), nullable=True),
        sa.Column("ai_rationale", sa.Text, nullable=True),
        sa.Column("ai_only", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("assess_error", sa.Text, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_table(
        "rlsa_cve_cache",
        sa.Column("advisory_id", sa.String(64), primary_key=True),
        sa.Column("cve_ids", sa.ARRAY(sa.String), nullable=False, server_default="{}"),
        sa.Column("fetched_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )


def downgrade() -> None:
    for tbl in ("sandbox_vuln", "rlsa_cve_cache", "sandbox_batch"):
        op.drop_table(tbl)
