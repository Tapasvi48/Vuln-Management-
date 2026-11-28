"""crowdstrike_cve: local copy of CrowdStrike Falcon per-CVE intelligence (ExPRT rating,
exploit status, actors, remediation), read by the scoring pipeline. New table only.

Revision ID: 0030
Revises: 0029
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None


def _jsonb_list(name: str) -> sa.Column:
    return sa.Column(
        name, postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")
    )


def upgrade() -> None:
    op.create_table(
        "crowdstrike_cve",
        sa.Column("cve_id", sa.String(32), primary_key=True),
        sa.Column("exprt_rating", sa.String(16), nullable=True),
        sa.Column("exploit_status", sa.Integer(), nullable=True),
        sa.Column("base_score", sa.Float(), nullable=True),
        sa.Column("severity", sa.String(16), nullable=True),
        sa.Column("vector", sa.String(128), nullable=True),
        sa.Column("is_cisa_kev", sa.Boolean(), nullable=False, server_default=sa.false()),
        _jsonb_list("actors"),
        sa.Column("description", sa.String(), nullable=True),
        _jsonb_list("remediation"),
        _jsonb_list("references"),
        _jsonb_list("vendor_advisory"),
        sa.Column("published_date", sa.String(40), nullable=True),
        sa.Column("sensor_host_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("source", sa.String(16), nullable=False, server_default="spotlight"),
        sa.Column(
            "synced_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )
    op.create_index("ix_crowdstrike_cve_exprt_rating", "crowdstrike_cve", ["exprt_rating"])


def downgrade() -> None:
    op.drop_index("ix_crowdstrike_cve_exprt_rating", table_name="crowdstrike_cve")
    op.drop_table("crowdstrike_cve")
