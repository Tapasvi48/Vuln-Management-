## Task 2: Migration 0011 — collapse solution status

Drops a column. There is no version control and no other copy of this data, so the backup step is not optional.

**Files:**
- Create: `backend/alembic/versions/0011_solution_status_collapse.py`
- Modify: `backend/app/models/vulnerability_group.py:78-79`, `backend/app/models/template.py:11,61-66`

**Interfaces:**
- Consumes: `collapse_solution_status`, `SOLUTION_STATUS_VALUES`, `DEFAULT_SOLUTION_STATUS` from Task 1.
- Produces: `vulnerability_group` with no `status` column and `solution_status` defaulting to `solution_not_available`; `vuln_field_definition` with no `status` row.

- [ ] **Step 1: Back up the database**

```bash
docker compose exec db pg_dump -U vuln -d vuln_platform -F c -f /tmp/pre-0011.dump
```

```bash
docker compose cp db:/tmp/pre-0011.dump ./data/backups/pre-0011.dump
```

Confirm the file exists and is non-empty before going further:

```bash
ls -la ./data/backups/pre-0011.dump
```

- [ ] **Step 2: Record the pre-migration counts**

```bash
docker compose exec db psql -U vuln -d vuln_platform -c "SELECT status, solution_status, count(*) FROM vulnerability_group GROUP BY 1,2 ORDER BY 1,2"
```

Save this output. Step 8 checks the post-migration counts against it.

- [ ] **Step 3: Write the migration**

Create `backend/alembic/versions/0011_solution_status_collapse.py`:

```python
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
```

- [ ] **Step 4: Update the model**

In `backend/app/models/vulnerability_group.py`, replace the two status lines (currently lines 78-79):

```python
    status: Mapped[str] = mapped_column(String(24), default="open", index=True)
    solution_status: Mapped[str] = mapped_column(String(32), default="no_response", index=True)
```

with:

```python
    solution_status: Mapped[str] = mapped_column(
        String(32), default=DEFAULT_SOLUTION_STATUS, index=True
    )
```

Add the import near the top, below `from app.db.base import Base`:

```python
from app.models.solution_status import DEFAULT_SOLUTION_STATUS
```

Replace the stale header comment block (currently lines 10-14) with:

```python
# solution_status: solution_available|solution_not_available|resolved - see
#   app/models/solution_status.py. Set manually in the UI; owner replies are not parsed.
# priority_source: sop|public_exploit|ai_reasoning|heuristic|unscored - see
#   app/prioritization/pipeline.py for the tier hierarchy.
```

- [ ] **Step 5: Update the template defaults**

In `backend/app/models/template.py`, line 11, change:

```python
SYSTEM_FIELD_KEYS = {"node_type", "lob", "owner", "status", "solution_status"}
```

to:

```python
SYSTEM_FIELD_KEYS = {"node_type", "lob", "owner", "solution_status"}
```

and replace `DEFAULT_WORKFLOW_FIELDS` (lines 61-66) with:

```python
# Platform-managed workflow state - neither scanned nor imported.
DEFAULT_WORKFLOW_FIELDS: list[tuple[str, str, str]] = [
    ("lob", "Line of Business", "text"),
    ("owner", "Owner", "text"),
    ("solution_status", "Solution Status", "select"),
]
```

- [ ] **Step 6: Write the model-level test**

Create `backend/tests/test_vulnerability_group_model.py`:

```python
from sqlalchemy import inspect

from app.models.solution_status import SOLUTION_NOT_AVAILABLE
from app.models.template import SYSTEM_FIELD_KEYS
from app.models.vulnerability_group import VulnerabilityGroup


def test_status_column_is_gone():
    columns = {c.key for c in inspect(VulnerabilityGroup).columns}
    assert "status" not in columns
    assert "solution_status" in columns


def test_status_is_no_longer_a_system_field():
    assert "status" not in SYSTEM_FIELD_KEYS
    assert "solution_status" in SYSTEM_FIELD_KEYS


def test_new_group_defaults_to_not_available(db):
    group = VulnerabilityGroup(
        dedup_key="k", group_key="k::LOB", node_type="router",
        vulnerability_name="v", lob="LOB", max_severity="high",
    )
    db.add(group)
    db.flush()
    assert group.solution_status == SOLUTION_NOT_AVAILABLE
```

- [ ] **Step 7: Run the migration**

```bash
docker compose restart backend
```

```bash
docker compose exec backend alembic upgrade head
```

Expected: `Running upgrade 0010 -> 0011`.

- [ ] **Step 8: Verify the data mapped correctly**

```bash
docker compose exec db psql -U vuln -d vuln_platform -c "SELECT solution_status, count(*) FROM vulnerability_group GROUP BY 1 ORDER BY 1"
```

Check against Step 2's output: the `resolved` count must equal the old `status='remediated'` count, and every old `no_response` and `risk_accepted` row must now sit in `solution_not_available`. Confirm the column is gone:

```bash
docker compose exec db psql -U vuln -d vuln_platform -c "\d vulnerability_group" | grep -c " status "
```

Expected: `0`.

- [ ] **Step 9: Verify tests**

The test database is built from `Base.metadata`, so it picks up the model change automatically. Drop it first so the stale table is rebuilt:

```bash
docker compose exec db psql -U vuln -d postgres -c "DROP DATABASE IF EXISTS vuln_platform_test"
```

```bash
docker compose exec backend pytest -v
```

Expected: 17 passed.

---

