"""Solution status categories become the three the owners use - "Solution available -
rollout pending", "Solution not available", "No remark" - plus resolved.

  * awaiting_vendor (0032) folds into solution_not_available; its vendor follow-up fields
    stay and keep working there.
  * solution_not_available was the default for every new vulnerability, so rows that no
    person ever set (no status event in the log, no vendor recorded) become no_remark.
  * the column default becomes no_remark.

Revision ID: 0035
Revises: 0034
"""

from alembic import op

revision = "0035"
down_revision = "0034"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("UPDATE vulnerability_group SET solution_status = 'solution_not_available' "
               "WHERE solution_status = 'awaiting_vendor'")
    op.execute(
        "UPDATE vulnerability_group g SET solution_status = 'no_remark' "
        "WHERE g.solution_status = 'solution_not_available' AND g.vendor_name IS NULL "
        "AND NOT EXISTS (SELECT 1 FROM vuln_event e WHERE e.vulnerability_group_id = g.id "
        "AND e.kind = 'status' AND e.actor = 'user')"
    )
    op.alter_column("vulnerability_group", "solution_status", server_default="no_remark")


def downgrade() -> None:
    op.execute("UPDATE vulnerability_group SET solution_status = 'solution_not_available' "
               "WHERE solution_status = 'no_remark'")
