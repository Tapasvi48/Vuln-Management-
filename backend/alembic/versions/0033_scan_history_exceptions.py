"""Scan history and exceptions:
  * host_scan - one row per host per scan (when, credentialed, complete, identifiers);
  * vuln_host_state - per-(vulnerability, host) open/fixed state, replayed from host_scan;
  * host_asset identity columns and last-scanned fields;
  * scan_import source / external_ref / host_count (for scans pulled from Tenable.sc);
  * risk_exception - exceptions (SOD) as their own records with a scope, replacing the
    single-vulnerability exception columns added in 0032 (existing ones are carried over).

Revision ID: 0033
Revises: 0032
"""

import uuid

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0033"
down_revision = "0032"
branch_labels = None
depends_on = None

UUIDT = postgresql.UUID(as_uuid=True)
JSONB = postgresql.JSONB()
TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "host_scan",
        sa.Column("id", UUIDT, primary_key=True),
        sa.Column("host_asset_id", UUIDT, sa.ForeignKey("host_asset.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scan_import_id", UUIDT, sa.ForeignKey("scan_import.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scan_started_at", TS, nullable=True),
        sa.Column("scan_ended_at", TS, nullable=True),
        sa.Column("credentialed", sa.Boolean(), nullable=True),
        sa.Column("complete", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("ip", sa.String(64), nullable=True),
        sa.Column("fqdn", sa.String(255), nullable=True),
        sa.Column("netbios_name", sa.String(255), nullable=True),
        sa.Column("mac_address", sa.String(255), nullable=True),
        sa.Column("scanner_uuid", sa.String(128), nullable=True),
        sa.Column("operating_system", sa.String(512), nullable=True),
        sa.Column("finding_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("properties", JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", TS, server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("host_asset_id", "scan_import_id", name="uq_host_scan"),
    )
    op.create_index("ix_host_scan_host_asset_id", "host_scan", ["host_asset_id"])
    op.create_index("ix_host_scan_scan_import_id", "host_scan", ["scan_import_id"])
    op.create_index("ix_host_scan_scan_ended_at", "host_scan", ["scan_ended_at"])

    op.create_table(
        "vuln_host_state",
        sa.Column("id", UUIDT, primary_key=True),
        sa.Column("lob", sa.String(128), nullable=False),
        sa.Column("group_key", sa.String(1088), nullable=False),
        sa.Column("host_asset_id", UUIDT, sa.ForeignKey("host_asset.id", ondelete="CASCADE"), nullable=False),
        sa.Column("status", sa.String(8), nullable=False),
        sa.Column("first_seen_at", TS, nullable=True),
        sa.Column("last_seen_at", TS, nullable=True),
        sa.Column("fixed_at", TS, nullable=True),
        sa.Column("fixed_by_scan_id", UUIDT, nullable=True),
        sa.Column("times_reopened", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("updated_at", TS, server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("group_key", "host_asset_id", name="uq_vuln_host_state"),
    )
    op.create_index("ix_vuln_host_state_lob", "vuln_host_state", ["lob"])
    op.create_index("ix_vuln_host_state_group_key", "vuln_host_state", ["group_key"])
    op.create_index("ix_vuln_host_state_host_asset_id", "vuln_host_state", ["host_asset_id"])
    op.create_index("ix_vuln_host_state_fixed_at", "vuln_host_state", ["fixed_at"])

    for column in (
        sa.Column("scanner_uuid", sa.String(128), nullable=True),
        sa.Column("mac_address", sa.String(255), nullable=True),
        sa.Column("operating_system", sa.String(512), nullable=True),
        sa.Column("identifiers", JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("last_scanned_at", TS, nullable=True),
        sa.Column("last_scan_import_id", UUIDT, nullable=True),
        sa.Column("last_credentialed", sa.Boolean(), nullable=True),
        sa.Column("scan_count", sa.Integer(), nullable=False, server_default="0"),
    ):
        op.add_column("host_asset", column)
    op.create_index("ix_host_asset_scanner_uuid", "host_asset", ["scanner_uuid"])

    op.add_column("scan_import", sa.Column("source", sa.String(16), nullable=False, server_default="upload"))
    op.add_column("scan_import", sa.Column("external_ref", sa.String(128), nullable=True))
    op.add_column("scan_import", sa.Column("host_count", sa.Integer(), nullable=False, server_default="0"))
    op.create_index("ix_scan_import_external_ref", "scan_import", ["external_ref"])

    op.create_table(
        "risk_exception",
        sa.Column("id", UUIDT, primary_key=True),
        sa.Column("reference", sa.String(128), nullable=False, unique=True),
        sa.Column("title", sa.String(512), nullable=True),
        sa.Column("status", sa.String(16), nullable=False, server_default="approved"),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("approver", sa.String(255), nullable=True),
        sa.Column("requested_by", sa.String(255), nullable=True),
        sa.Column("approved_at", TS, nullable=True),
        sa.Column("valid_from", TS, nullable=True),
        sa.Column("expires_at", TS, nullable=True),
        sa.Column("scope", JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("source", sa.String(16), nullable=False, server_default="manual"),
        sa.Column("external_id", sa.String(128), nullable=True),
        sa.Column("raw", JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", TS, server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", TS, server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_risk_exception_reference", "risk_exception", ["reference"])

    # Carry the per-vulnerability exceptions recorded under 0032 into the new table.
    conn = op.get_bind()
    rows = conn.execute(sa.text(
        "SELECT group_key, exception_ref, exception_reason, exception_approver, "
        "exception_expires_at FROM vulnerability_group WHERE exception_ref IS NOT NULL"
    )).fetchall()
    table = sa.table(
        "risk_exception",
        sa.column("id", UUIDT), sa.column("reference", sa.String), sa.column("reason", sa.Text),
        sa.column("approver", sa.String), sa.column("expires_at", TS), sa.column("scope", JSONB),
        sa.column("status", sa.String), sa.column("source", sa.String),
    )
    by_ref: dict = {}
    for group_key, ref, reason, approver, expires in rows:
        entry = by_ref.setdefault(ref, {"id": uuid.uuid4(), "reference": ref, "reason": reason,
                                        "approver": approver, "expires_at": expires,
                                        "scope": {"group_keys": []}, "status": "approved",
                                        "source": "manual"})
        entry["scope"]["group_keys"].append(group_key)
    if by_ref:
        op.bulk_insert(table, list(by_ref.values()))

    for name in ("exception_ref", "exception_reason", "exception_approver", "exception_expires_at"):
        op.drop_column("vulnerability_group", name)


def downgrade() -> None:
    op.add_column("vulnerability_group", sa.Column("exception_ref", sa.String(128), nullable=True))
    op.add_column("vulnerability_group", sa.Column("exception_reason", sa.Text(), nullable=True))
    op.add_column("vulnerability_group", sa.Column("exception_approver", sa.String(255), nullable=True))
    op.add_column("vulnerability_group", sa.Column("exception_expires_at", TS, nullable=True))
    op.drop_table("risk_exception")
    op.drop_index("ix_scan_import_external_ref", table_name="scan_import")
    for name in ("host_count", "external_ref", "source"):
        op.drop_column("scan_import", name)
    op.drop_index("ix_host_asset_scanner_uuid", table_name="host_asset")
    for name in ("scan_count", "last_credentialed", "last_scan_import_id", "last_scanned_at",
                 "identifiers", "operating_system", "mac_address", "scanner_uuid"):
        op.drop_column("host_asset", name)
    op.drop_table("vuln_host_state")
    op.drop_table("host_scan")
