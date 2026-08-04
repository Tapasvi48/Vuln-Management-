"""Collapse status + solution_status into one three-value field

`vulnerability_group` carried two overlapping status axes: `status`
(open|remediated|risk_accepted) and `solution_status`
(solution_available|solution_not_available|no_response). Users think in one axis - is a fix
available, is one not available, or is this done - so `status` is dropped and
`solution_status` becomes solution_available|solution_not_available|resolved.

The data step runs in Python through app.models.solution_status.collapse_solution_status
rather than as a CASE expression, so the mapping lives in exactly one place and stays
unit-tested. Row counts here are POC-scale; a chunked UPDATE is not warranted.

Downgrade is lossy and says so: `resolved` cannot be split back into
"remediated" versus "was already resolved", so every resolved row returns as remediated,
and risk_accepted is gone for good.

Revision ID: 0011
Revises: 0010
"""

import sqlalchemy as sa
from alembic import op

from app.models.solution_status import (
    DEFAULT_SOLUTION_STATUS,
    RESOLVED,
    collapse_solution_status,
)

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()

    rows = bind.execute(
        sa.text("SELECT id, status, solution_status FROM vulnerability_group")
    ).fetchall()

    updates = [
        {"row_id": row.id, "value": collapse_solution_status(row.status, row.solution_status)}
        for row in rows
    ]
    if updates:
        bind.execute(
            sa.text(
                "UPDATE vulnerability_group SET solution_status = :value WHERE id = :row_id"
            ),
            updates,
        )

    op.alter_column(
        "vulnerability_group",
        "solution_status",
        existing_type=sa.String(32),
        server_default=DEFAULT_SOLUTION_STATUS,
        existing_nullable=False,
    )
    op.drop_column("vulnerability_group", "status")

    # The template must stop advertising a field that no longer exists, and offer the new
    # option list for the one that remains.
    bind.execute(sa.text("DELETE FROM vuln_field_definition WHERE field_key = 'status'"))
    bind.execute(
        sa.text(
            "UPDATE vuln_field_definition SET options = :options "
            "WHERE field_key = 'solution_status'"
        ),
        {"options": '["solution_available", "solution_not_available", "resolved"]'},
    )


def downgrade() -> None:
    bind = op.get_bind()

    op.add_column(
        "vulnerability_group",
        sa.Column("status", sa.String(24), nullable=False, server_default="open"),
    )
    op.create_index(
        "ix_vulnerability_group_status", "vulnerability_group", ["status"]
    )

    # Lossy: resolved -> remediated. risk_accepted is not recoverable.
    bind.execute(
        sa.text("UPDATE vulnerability_group SET status = 'remediated' WHERE solution_status = :r"),
        {"r": RESOLVED},
    )
    bind.execute(
        sa.text(
            "UPDATE vulnerability_group SET solution_status = 'no_response' "
            "WHERE solution_status = :r"
        ),
        {"r": RESOLVED},
    )

    op.alter_column(
        "vulnerability_group",
        "solution_status",
        existing_type=sa.String(32),
        server_default="no_response",
        existing_nullable=False,
    )
    bind.execute(
        sa.text(
            "INSERT INTO vuln_field_definition "
            "(id, field_key, label, field_type, source, options, is_required, is_system, "
            "sort_order) VALUES (gen_random_uuid(), 'status', 'Status', 'select', 'workflow', "
            "'[\"open\", \"remediated\", \"risk_accepted\"]', false, true, 0) "
            "ON CONFLICT (field_key) DO NOTHING"
        )
    )
