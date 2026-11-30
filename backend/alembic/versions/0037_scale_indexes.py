"""Scale: denormalised rating source / open-host count on vulnerability_group, and indexes
for server-side filtering of lakhs of findings.

* vulnerability_group.rating_source - "crowdstrike" | "public", set at scoring; filterable.
* vulnerability_group.open_host_count - hosts with it open (blast radius), set at scoring.
* pg_trgm indexes for "contains" search on names / hosts; GIN on cve arrays.
* raw_finding / normalized_finding / vuln_host_state indexes used by the lists and lifecycle.

Revision ID: 0037
Revises: 0036
"""

import sqlalchemy as sa
from alembic import op

revision = "0037"
down_revision = "0036"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("vulnerability_group", sa.Column("rating_source", sa.String(16), nullable=True))
    op.add_column("vulnerability_group", sa.Column("open_host_count", sa.Integer, nullable=False, server_default="0"))
    op.create_index("ix_vulnerability_group_rating_source", "vulnerability_group", ["rating_source"])
    op.create_index("ix_vulnerability_group_open_host_count", "vulnerability_group", ["open_host_count"])
    op.execute(
        "UPDATE vulnerability_group SET rating_source = score_breakdown->'cve_profile'->>'rating_source' "
        "WHERE risk_score IS NOT NULL"
    )
    op.execute(
        "UPDATE vulnerability_group g SET open_host_count = s.n FROM "
        "(SELECT group_key, count(*) AS n FROM vuln_host_state WHERE status = 'open' GROUP BY group_key) s "
        "WHERE s.group_key = g.group_key"
    )
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
    op.execute("CREATE INDEX IF NOT EXISTS ix_vg_name_trgm ON vulnerability_group USING gin (vulnerability_name gin_trgm_ops)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_vg_cve_list_gin ON vulnerability_group USING gin (cve_list)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_vg_node_type ON vulnerability_group (node_type)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_raw_finding_host_ip ON raw_finding (host_ip)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_raw_finding_plugin_name_trgm ON raw_finding USING gin (plugin_name gin_trgm_ops)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_raw_finding_severity ON raw_finding (severity)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_normalized_finding_raw ON normalized_finding (raw_finding_id)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_vgi_normalized ON vulnerability_group_instance (normalized_finding_id)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_vhs_group_status ON vuln_host_state (group_key, status)")
    op.execute("CREATE INDEX IF NOT EXISTS ix_host_asset_lob ON host_asset (lob)")


def downgrade() -> None:
    for ix in ("ix_vg_name_trgm", "ix_vg_cve_list_gin", "ix_vg_node_type", "ix_raw_finding_host_ip",
               "ix_raw_finding_plugin_name_trgm", "ix_raw_finding_severity", "ix_normalized_finding_raw",
               "ix_vgi_normalized", "ix_vhs_group_status", "ix_host_asset_lob"):
        op.execute(f"DROP INDEX IF EXISTS {ix}")
    op.drop_index("ix_vulnerability_group_open_host_count", table_name="vulnerability_group")
    op.drop_index("ix_vulnerability_group_rating_source", table_name="vulnerability_group")
    op.drop_column("vulnerability_group", "open_host_count")
    op.drop_column("vulnerability_group", "rating_source")
