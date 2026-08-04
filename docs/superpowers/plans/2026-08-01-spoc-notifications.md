# SPOC Directory, Solution Status, and Notification Center — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Collapse vulnerability status into one three-value field, add a SPOC contact directory (LOB-scoped and OEM-scoped, with admin-defined contact types), and build a Notification Center that emails a LOB or an OEM a templated digest of its unique vulnerabilities.

**Architecture:** Three additive migrations on the existing FastAPI + SQLAlchemy 2.0 + Postgres backend. Contact data lives in four new tables (`spoc_type`, `oem`, `oem_alias`, `spoc`); notification data in three more (`email_template`, `notification_batch`, `notification_batch_item`). Send logic is three independently testable functions in `app/notifications/digest.py` — resolve recipients, render, send — so recipient rules and HTML rendering are unit-tested without SMTP. Frontend adds four React pages using the existing Stitch tokens.

**Tech Stack:** Python 3.11+, FastAPI, SQLAlchemy 2.0 (`Mapped`/`mapped_column`), Alembic, Postgres 16, pydantic v2, bleach. React 18, TypeScript, MUI v6, TanStack Query v5, TipTap 2, Vite.

## Global Constraints

- **No git.** This project is not a git repository and must not become one. There are no commit steps in this plan. Every task ends with a verification step instead.
- **Nothing leaves the machine.** No hosting, no publishing, no pushing, no external sharing of code or data. The only outbound network calls are package installs from PyPI/npm.
- **No undo.** Without version control, a bad migration is unrecoverable. Every destructive migration task begins with a local `pg_dump` to `data/backups/`.
- Backend has **no hot reload for migrations**: `docker compose restart backend` after model changes; migrations run via `docker compose exec backend alembic upgrade head`.
- Ollama calls take ~96s — do not add any to this feature's request paths.
- All new UI uses the tokens in `frontend/src/theme/stitch.ts` verbatim. No invented hex values.
- Database tables and SQLAlchemy classes keep `vulnerability_group` naming. The rename to "unique vulnerability" is **API paths and UI labels only**.
- Python style follows the existing codebase: `Mapped[...]`/`mapped_column`, module-level comments explaining *why*, pydantic `ConfigDict(from_attributes=True)` on `*Out` schemas.
- Every route module gets `router = APIRouter(prefix="/api/<name>", tags=["<name>"])` and is registered in `app/main.py`.
- **Test counts:** the per-task count ("Expected: 12 passed") is authoritative. The running cumulative totals are indicative only — do not treat a cumulative mismatch as a failure if every per-task count is met.

## File Structure

**Backend — create**

| Path | Responsibility |
|---|---|
| `app/models/solution_status.py` | The three status constants and the legacy-collapse function. Shared by the migration and the API so the mapping exists once. |
| `app/models/spoc.py` | `SpocType`, `Spoc` |
| `app/models/oem.py` | `Oem`, `OemAlias` |
| `app/models/notification.py` | `EmailTemplate`, `NotificationBatch`, `NotificationBatchItem` |
| `app/notifications/oem_registry.py` | Name normalization, alias resolution, unmapped-value discovery |
| `app/notifications/sanitize.py` | The bleach allowlist and `sanitize_html` |
| `app/notifications/digest.py` | `resolve_recipients`, `render_digest`, `send_digest` |
| `app/notifications/field_catalog.py` | Which field keys each category contains, and their labels |
| `app/schemas/spocs.py`, `app/schemas/oems.py`, `app/schemas/notifications.py` | Request/response models |
| `app/api/routes/spocs.py`, `app/api/routes/oems.py`, `app/api/routes/notifications.py` | Routes |
| `alembic/versions/0011_solution_status_collapse.py` | |
| `alembic/versions/0012_spoc_directory.py` | |
| `alembic/versions/0013_notification_center.py` | |
| `tests/conftest.py` + `tests/test_*.py` | |

**Backend — modify**

`app/models/vulnerability_group.py` (drop `status`), `app/models/template.py` (system field keys, workflow defaults), `app/models/__init__.py` (register new models for Alembic), `app/api/routes/vulnerability_groups.py` (prefix rename, drop `status` filter, delete `/notify`), `app/api/routes/dashboard.py` (status split → solution status), `app/schemas/vulnerability_groups.py`, `app/notifications/email_sender.py` (add `send_html_email`), `app/main.py`, `requirements.txt`, `pyproject.toml`.

**Frontend — create**

`src/api/spocs.ts`, `src/api/notifications.ts` (client.ts is already 977 lines; new domains get their own modules rather than growing it), `src/pages/SpocDirectoryPage.tsx`, `src/pages/EmailTemplatesPage.tsx`, `src/pages/NotificationCenterPage.tsx`, `src/pages/NotificationHistoryPage.tsx`, `src/components/spoc/{SpocTypesTab,LobSpocsTab,OemSpocsTab,UnmappedOemsTab,SpocFormDialog}.tsx`, `src/components/notifications/{RichTextEditor,FieldCategoryPicker,RecipientChips,VulnSelectionTable}.tsx`, `src/components/lob/OemContactsSection.tsx`.

**Frontend — modify**

`src/api/client.ts` (paths + type rename), `src/pages/VulnerabilityGroupsPage.tsx` → `UniqueVulnerabilitiesPage.tsx`, `src/components/tables/templateColumns.tsx`, `src/components/layout/navConfig.ts`, `src/App.tsx`, `src/pages/LobWorkspacePage.tsx`, `package.json`.

---

## Task 0: Test harness

Nothing in this plan is verifiable today — pytest is not installed and there is no test directory. Postgres `ARRAY` and `JSONB` columns rule out sqlite, so tests run against a real database.

**Files:**
- Create: `backend/tests/__init__.py`, `backend/tests/conftest.py`, `backend/tests/test_harness.py`
- Modify: `backend/requirements.txt`, `backend/pyproject.toml`
- Create: `backend/pytest.ini`

**Interfaces:**
- Produces: pytest fixtures `db` (a `Session` rolled back after each test) and `client` (a `TestClient` with `get_db` overridden to `db`). Every later backend task consumes these.

- [ ] **Step 1: Add dependencies**

In `backend/requirements.txt` append:

```
bleach>=6.2
pytest>=8.3
```

In `backend/pyproject.toml`, add `"bleach>=6.2"` to the `dependencies` list, and add below it:

```toml
[project.optional-dependencies]
dev = ["pytest>=8.3"]
```

- [ ] **Step 2: Add pytest config**

Create `backend/pytest.ini`:

```ini
[pytest]
testpaths = tests
python_files = test_*.py
addopts = -q
filterwarnings =
    ignore::DeprecationWarning
```

- [ ] **Step 3: Write the conftest**

Create `backend/tests/__init__.py` (empty file).

Create `backend/tests/conftest.py`:

```python
"""Test fixtures. Tests run inside the backend container against a separate
`vuln_platform_test` database on the same Postgres service - sqlite is not an option
because the schema uses ARRAY and JSONB throughout.

Tables are built with Base.metadata.create_all, not Alembic: migrations are verified
separately through the pure functions they call (see tests/test_solution_status.py).
Each test runs inside a transaction that is rolled back, so tests never see each other.
"""

import os
from collections.abc import Generator

import psycopg
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

import app.models  # noqa: F401  - registers every mapper on Base.metadata
from app.api.deps import get_db
from app.config import settings
from app.db.base import Base
from app.main import app  # MUST come after `import app.models`

TEST_DB_NAME = "vuln_platform_test"


def _test_database_url() -> str:
    base = settings.database_url.rsplit("/", 1)[0]
    return f"{base}/{TEST_DB_NAME}"


def _create_test_database() -> None:
    """CREATE DATABASE cannot run inside a transaction, so use a raw autocommit
    connection to the maintenance database."""
    admin_dsn = settings.database_url.replace("postgresql+psycopg://", "postgresql://")
    admin_dsn = admin_dsn.rsplit("/", 1)[0] + "/postgres"
    with psycopg.connect(admin_dsn, autocommit=True) as conn:
        exists = conn.execute(
            "SELECT 1 FROM pg_database WHERE datname = %s", (TEST_DB_NAME,)
        ).fetchone()
        if not exists:
            conn.execute(f'CREATE DATABASE "{TEST_DB_NAME}"')


@pytest.fixture(scope="session")
def engine():
    _create_test_database()
    eng = create_engine(_test_database_url(), pool_pre_ping=True)
    Base.metadata.drop_all(eng)
    Base.metadata.create_all(eng)
    yield eng
    eng.dispose()


@pytest.fixture()
def db(engine) -> Generator[Session, None, None]:
    connection = engine.connect()
    transaction = connection.begin()
    session = sessionmaker(bind=connection, autoflush=False, autocommit=False)()
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


@pytest.fixture()
def client(db: Session) -> Generator[TestClient, None, None]:
    app.dependency_overrides[get_db] = lambda: db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
```

- [ ] **Step 4: Write a harness smoke test**

Create `backend/tests/test_harness.py`:

```python
from sqlalchemy import text

from app.models.line_of_business import LineOfBusiness


def test_db_fixture_can_write_and_rolls_back(db):
    db.add(LineOfBusiness(name="Harness LOB"))
    db.flush()
    assert db.query(LineOfBusiness).filter_by(name="Harness LOB").one_or_none() is not None


def test_previous_test_was_rolled_back(db):
    assert db.query(LineOfBusiness).filter_by(name="Harness LOB").one_or_none() is None


def test_client_fixture_reaches_the_app(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_engine_is_the_test_database(db):
    name = db.execute(text("SELECT current_database()")).scalar_one()
    assert name == "vuln_platform_test"
```

- [ ] **Step 5: Install and run**

```bash
docker compose exec backend pip install -r requirements.txt
```

```bash
docker compose exec backend pytest -v
```

Expected: 4 passed. If `test_previous_test_was_rolled_back` fails, the rollback wiring in the `db` fixture is wrong — fix it before continuing, because every later task depends on test isolation.

- [ ] **Step 6: Verify**

Confirm `docker compose exec backend pytest -v` reports 4 passed and that `vuln_platform` (the real database) has no `line_of_business` row named "Harness LOB":

```bash
docker compose exec db psql -U vuln -d vuln_platform -c "SELECT count(*) FROM line_of_business WHERE name = 'Harness LOB'"
```

Expected: `0`.

---

## Task 1: `collapse_solution_status()`

The migration and the API must agree on what the old two-field state maps to. Putting the mapping in one plain function lets the migration call it directly, so there is no SQL/Python duplication to drift.

**Files:**
- Create: `backend/app/models/solution_status.py`
- Test: `backend/tests/test_solution_status.py`

**Interfaces:**
- Produces: `SOLUTION_STATUS_VALUES: tuple[str, ...]`, constants `SOLUTION_AVAILABLE`, `SOLUTION_NOT_AVAILABLE`, `RESOLVED`, and `collapse_solution_status(status: str | None, solution_status: str | None) -> str`. Consumed by Task 2 (migration), Task 3 (schema validation).

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_solution_status.py`:

```python
import pytest

from app.models.solution_status import (
    RESOLVED,
    SOLUTION_AVAILABLE,
    SOLUTION_NOT_AVAILABLE,
    SOLUTION_STATUS_VALUES,
    collapse_solution_status,
)


def test_values_are_exactly_three():
    assert SOLUTION_STATUS_VALUES == (
        SOLUTION_AVAILABLE,
        SOLUTION_NOT_AVAILABLE,
        RESOLVED,
    )


def test_remediated_becomes_resolved():
    assert collapse_solution_status("remediated", "solution_available") == RESOLVED


def test_remediated_wins_over_any_solution_status():
    assert collapse_solution_status("remediated", "no_response") == RESOLVED


def test_no_response_becomes_not_available():
    assert collapse_solution_status("open", "no_response") == SOLUTION_NOT_AVAILABLE


def test_risk_accepted_becomes_not_available():
    assert collapse_solution_status("risk_accepted", "no_response") == SOLUTION_NOT_AVAILABLE


def test_solution_available_survives():
    assert collapse_solution_status("open", "solution_available") == SOLUTION_AVAILABLE


def test_already_resolved_survives():
    assert collapse_solution_status("open", "resolved") == RESOLVED


@pytest.mark.parametrize("junk", [None, "", "wat", "closed"])
def test_unknown_values_fall_back_to_not_available(junk):
    assert collapse_solution_status(junk, junk) == SOLUTION_NOT_AVAILABLE
```

- [ ] **Step 2: Run to verify it fails**

```bash
docker compose exec backend pytest tests/test_solution_status.py -v
```

Expected: collection error, `ModuleNotFoundError: No module named 'app.models.solution_status'`.

- [ ] **Step 3: Write the implementation**

Create `backend/app/models/solution_status.py`:

```python
"""The single status axis a unique vulnerability carries.

This replaces the old pair of fields (`status` = open|remediated|risk_accepted and
`solution_status` = solution_available|solution_not_available|no_response), which
overlapped and left users guessing which one meant "done".

`collapse_solution_status` is the one place the old-to-new mapping is written. Migration
0011 imports and calls it row by row rather than re-expressing the same rules in SQL - two
copies of this mapping would eventually disagree.

Note what is deliberately lost: "no fix exists" and "nobody replied yet" both land on
solution_not_available. Whether a SPOC was actually asked is answered by notification_batch
history, not by this field.
"""

SOLUTION_AVAILABLE = "solution_available"
SOLUTION_NOT_AVAILABLE = "solution_not_available"
RESOLVED = "resolved"

SOLUTION_STATUS_VALUES: tuple[str, ...] = (
    SOLUTION_AVAILABLE,
    SOLUTION_NOT_AVAILABLE,
    RESOLVED,
)

DEFAULT_SOLUTION_STATUS = SOLUTION_NOT_AVAILABLE

# Legacy vulnerability_group.status values, pre-0011.
_LEGACY_STATUS_REMEDIATED = "remediated"


def collapse_solution_status(status: str | None, solution_status: str | None) -> str:
    """Map a pre-0011 (status, solution_status) pair onto the single new value.

    `status='remediated'` wins outright: the work is done, whatever the owner last said
    about fix availability. Everything else keeps its solution_status when that value
    survived the collapse, and falls back to solution_not_available otherwise - which
    absorbs the retired `no_response` as well as any junk left by older code.
    """
    if status == _LEGACY_STATUS_REMEDIATED:
        return RESOLVED
    if solution_status in SOLUTION_STATUS_VALUES:
        return solution_status
    return DEFAULT_SOLUTION_STATUS
```

- [ ] **Step 4: Run to verify it passes**

```bash
docker compose exec backend pytest tests/test_solution_status.py -v
```

Expected: 11 passed (7 test functions; the final `parametrize` expands to 4 cases).

- [ ] **Step 5: Verify**

Run the whole suite to confirm nothing regressed:

```bash
docker compose exec backend pytest -v
```

Expected: 14 passed.

---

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

## Task 3: Remove `status` from the backend API

**Files:**
- Modify: `backend/app/api/routes/vulnerability_groups.py`, `backend/app/schemas/vulnerability_groups.py`, `backend/app/api/routes/dashboard.py`
- Test: `backend/tests/test_vulnerability_routes.py`

**Interfaces:**
- Consumes: `SOLUTION_STATUS_VALUES` from Task 1.
- Produces: `/api/vulnerability-groups` no longer accepts or returns `status`. The dashboard's per-template-field split keys off `solution_status`. (The path itself is renamed in Task 4.)

- [ ] **Step 1: Read the current shape**

```bash
docker compose exec backend grep -n "status" app/schemas/vulnerability_groups.py app/api/routes/dashboard.py
```

Note every hit. The edits below must account for all of them; if a hit is not covered, handle it the same way (drop `status`, keep `solution_status`).

- [ ] **Step 2: Write the failing test**

Create `backend/tests/test_vulnerability_routes.py`:

```python
import pytest

from app.models.solution_status import RESOLVED, SOLUTION_AVAILABLE
from app.models.vulnerability_group import VulnerabilityGroup


@pytest.fixture()
def group(db):
    g = VulnerabilityGroup(
        dedup_key="dk", group_key="dk::Banking", node_type="router",
        vulnerability_name="OpenSSL CVE-2024-1", lob="Banking", max_severity="critical",
    )
    db.add(g)
    db.flush()
    return g


def test_list_does_not_expose_status(client, group):
    body = client.get("/api/vulnerability-groups").json()
    assert body["items"], "expected the seeded group in the list"
    assert "status" not in body["items"][0]
    assert "solution_status" in body["items"][0]


def test_filter_by_solution_status(client, group):
    hits = client.get(
        "/api/vulnerability-groups", params={"solution_status": SOLUTION_AVAILABLE}
    ).json()
    assert hits["total"] == 0

    hits = client.get(
        "/api/vulnerability-groups", params={"solution_status": "solution_not_available"}
    ).json()
    assert hits["total"] == 1


def test_patch_solution_status(client, group):
    response = client.patch(
        f"/api/vulnerability-groups/{group.id}", json={"solution_status": RESOLVED}
    )
    assert response.status_code == 200
    assert response.json()["solution_status"] == RESOLVED


def test_patch_rejects_an_unknown_solution_status(client, group):
    response = client.patch(
        f"/api/vulnerability-groups/{group.id}", json={"solution_status": "remediated"}
    )
    assert response.status_code == 422


def test_patch_rejects_the_removed_status_field(client, group):
    response = client.patch(
        f"/api/vulnerability-groups/{group.id}", json={"status": "remediated"}
    )
    assert response.status_code == 422
```

- [ ] **Step 3: Run to verify it fails**

```bash
docker compose exec backend pytest tests/test_vulnerability_routes.py -v
```

Expected: failures on `status` still being present, and on the two 422 cases returning 200.

- [ ] **Step 4: Update the schemas**

In `backend/app/schemas/vulnerability_groups.py`: delete the `status: str` field from the `*Out` models, and delete `status` from the update model. Add validation to the update model's `solution_status` so an unknown value is a 422, and forbid unknown keys so a stray `status` is rejected rather than ignored:

```python
from pydantic import BaseModel, ConfigDict, field_validator

from app.models.solution_status import SOLUTION_STATUS_VALUES


class VulnerabilityGroupUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    owner: str | None = None
    solution_status: str | None = None
    tags: list[str] | None = None
    custom_fields: dict | None = None

    @field_validator("solution_status")
    @classmethod
    def _known_solution_status(cls, value: str | None) -> str | None:
        if value is not None and value not in SOLUTION_STATUS_VALUES:
            raise ValueError(f"solution_status must be one of {SOLUTION_STATUS_VALUES}")
        return value
```

Keep whatever other fields the existing update model already had (match it field for field — only `status` is removed and the validator plus `extra="forbid"` are added).

- [ ] **Step 5: Update the routes**

In `backend/app/api/routes/vulnerability_groups.py`, delete the `status: str | None = None` query parameter from the list endpoint and the two lines that apply it:

```python
    if status:
        query = query.filter(VulnerabilityGroup.status == status)
```

Leave the `solution_status` filter (lines 106, 123-124) exactly as it is.

- [ ] **Step 6: Update the dashboard**

In `backend/app/api/routes/dashboard.py`, the aggregation at line 144 splits by `VulnerabilityGroup.status`. Change the grouped column to `VulnerabilityGroup.solution_status` and update the docstring above it to say "Solution-status split by a template field (person/OEM/etc.) within a LOB". Rename any `by_status` response key to `by_solution_status` — the frontend already has a `by_solution_status` bucket (`client.ts:226`), so check whether the old key is consumed anywhere:

```bash
docker compose exec backend grep -rn "by_status" app/
```

If the key is referenced in the schema, rename it there too.

- [ ] **Step 7: Run to verify it passes**

```bash
docker compose exec backend pytest -v
```

Expected: 22 passed.

- [ ] **Step 8: Verify the live API**

```bash
docker compose restart backend && sleep 5 && curl -s "http://localhost:8000/api/vulnerability-groups?limit=1" | head -c 600
```

Expected: JSON containing `solution_status` and no `"status"` key on the item. Then:

```bash
curl -s "http://localhost:8000/api/dashboard" -o /dev/null -w "%{http_code}\n"
```

Expected: `200`.

---

## Task 4: Rename to "Unique Vulnerabilities" and drop Status from the UI

Both halves of the rename land here: the API path moves from `/api/vulnerability-groups` to `/api/vulnerabilities`, and the frontend follows in the same task so the app is never broken between them.

**Files:**
- Modify: `backend/app/api/routes/vulnerability_groups.py:19` (prefix), `backend/tests/test_vulnerability_routes.py` (paths)
- Modify: `frontend/src/api/client.ts`, `frontend/src/components/tables/templateColumns.tsx`, `frontend/src/components/layout/navConfig.ts:23`, `frontend/src/App.tsx:10,33`
- Rename: `frontend/src/pages/VulnerabilityGroupsPage.tsx` → `frontend/src/pages/UniqueVulnerabilitiesPage.tsx`

**Interfaces:**
- Produces: `/api/vulnerabilities` (all sub-paths preserved: `/{id}`, `/{id}/preview-priority`, `/reprioritize`, `/reprioritize/status`, `/reprioritize/stop`, `/reprioritize-batch`, `/rank-test-run`, `/rank-test-run/status`). TypeScript type `UniqueVulnerability` replaces `VulnerabilityGroup`. Consumed by Tasks 18-24.

- [ ] **Step 1: Change the router prefix**

In `backend/app/api/routes/vulnerability_groups.py` line 19:

```python
router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])
```

The module filename, the model, and the table stay as they are — this is a URL change only.

- [ ] **Step 2: Update the backend tests to the new path**

In `backend/tests/test_vulnerability_routes.py`, replace every `/api/vulnerability-groups` with `/api/vulnerabilities`.

- [ ] **Step 3: Run to verify the backend rename**

```bash
docker compose exec backend pytest tests/test_vulnerability_routes.py -v
```

Expected: 5 passed.

```bash
docker compose restart backend && sleep 5 && curl -s -o /dev/null -w "%{http_code}\n" "http://localhost:8000/api/vulnerability-groups?limit=1"
```

Expected: `404` — the old path is gone, which is intended.

- [ ] **Step 4: Find every frontend reference**

```bash
grep -rn "vulnerability-groups\|VulnerabilityGroup" frontend/src/
```

Every hit must be handled in Steps 5-7. Work from this list rather than from memory.

- [ ] **Step 5: Update `client.ts`**

Replace the string `/api/vulnerability-groups` with `/api/vulnerabilities` everywhere (9 occurrences, at lines 266, 274, 284, 292, 319, 326, 332, 337, 360, 381, 386 per the grep above — use the grep output as the authority).

Rename the exported types and drop the `status` field:

- `interface VulnerabilityGroup` → `interface UniqueVulnerability`; delete its `status: string;` line (line 89), keep `solution_status: string;`.
- `VulnerabilityGroupDetail` → `UniqueVulnerabilityDetail`
- `VulnerabilityGroupListResponse` → `UniqueVulnerabilityListResponse`
- `VulnerabilityGroupFilters` → `UniqueVulnerabilityFilters`; delete its `status?: string` if present, keep `solution_status?: string`.
- `VulnerabilityGroupUpdate` → `UniqueVulnerabilityUpdate`; delete `status?: string`.
- Functions: `listVulnerabilityGroups` → `listUniqueVulnerabilities`, `getVulnerabilityGroup` → `getUniqueVulnerability`, `updateVulnerabilityGroup` → `updateUniqueVulnerability`.
- Delete `notifyOwner` (line ~290-293) and its return type — the per-group notify endpoint is removed in Task 12. Note the compile errors this creates; they are fixed in Step 7.
- At line 464, `vulnerability_groups: VulnerabilityGroup[]` on the asset detail type becomes `vulnerabilities: UniqueVulnerability[]`. Check the backend key name first:

```bash
docker compose exec backend grep -n "vulnerability_groups" app/schemas/hosts.py
```

If the backend returns `vulnerability_groups`, leave the property name alone and only change its element type — renaming a wire key is out of scope here.

Add the shared status constant so the UI and API agree:

```typescript
export const SOLUTION_STATUS_OPTIONS = [
  { value: "solution_available", label: "Solution available" },
  { value: "solution_not_available", label: "Solution not available" },
  { value: "resolved", label: "Resolved" },
] as const;
```

- [ ] **Step 6: Update the columns**

In `frontend/src/components/tables/templateColumns.tsx`, remove the Status column definition and any `status` entry in the field-key-to-column map. Point the Solution Status column's `valueOptions` (or its rendering map) at `SOLUTION_STATUS_OPTIONS` imported from `client.ts`, so there is one list of labels.

- [ ] **Step 7: Rename the page**

```bash
mv frontend/src/pages/VulnerabilityGroupsPage.tsx frontend/src/pages/UniqueVulnerabilitiesPage.tsx
```

In that file: rename the exported component `VulnerabilityGroupsPage` → `UniqueVulnerabilitiesPage`, update the imported type and function names to their new spellings, change the page title and any visible copy from "Vulnerability Groups" to "Unique Vulnerabilities", remove the Status filter control and its state, and remove the "Notify owner" action and its `notifyOwner` call.

Add a one-line description under the page header so the name is self-explaining. `PageHeader` takes `title`, `description`, and `actions` — see `LinesOfBusinessPage.tsx:127`:

```tsx
<PageHeader
  title="Unique Vulnerabilities"
  description="One row per distinct vulnerability after deduplication, scoped to a line of business."
/>
```

- [ ] **Step 8: Update routing and nav**

In `frontend/src/App.tsx`, line 10:

```tsx
import { UniqueVulnerabilitiesPage } from "./pages/UniqueVulnerabilitiesPage";
```

and line 33:

```tsx
<Route path="/vulnerabilities" element={<UniqueVulnerabilitiesPage />} />
```

The URL `/vulnerabilities` is already correct — only the component changes.

In `frontend/src/components/layout/navConfig.ts`, line 23:

```typescript
  { label: "Unique Vulnerabilities", path: "/vulnerabilities" },
```

- [ ] **Step 9: Verify the build**

```bash
cd frontend && npm run build
```

Expected: `tsc -b` clean, no errors. Any remaining error naming `VulnerabilityGroup` or `notifyOwner` is a reference Step 4's grep caught but Steps 5-7 missed — fix it and rerun.

- [ ] **Step 10: Verify in the browser**

```bash
docker compose restart frontend
```

Open `http://localhost:5173/vulnerabilities`. Confirm: nav reads "Unique Vulnerabilities", the table has no Status column, the Solution Status filter offers exactly three options, and changing a row's solution status persists after a page reload.

---

## Task 5: `normalize_oem_name()`

OEM names arrive from inventory spreadsheets and scan CPE strings, spelled inconsistently. Normalization is what lets "Cisco Systems, Inc." and "CISCO" resolve to one registry entry.

**Files:**
- Create: `backend/app/notifications/oem_registry.py`
- Test: `backend/tests/test_oem_registry.py`

**Interfaces:**
- Produces: `normalize_oem_name(raw: str | None) -> str`. Consumed by Task 6 (the `normalized_alias` column), Task 7 (`resolve_oem`, `discover_unmapped_oems`), Task 10 (routes).

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_oem_registry.py`:

```python
import pytest

from app.notifications.oem_registry import normalize_oem_name


@pytest.mark.parametrize(
    "raw",
    ["Cisco", "cisco", "  CISCO  ", "Cisco Systems", "Cisco Systems, Inc.", "Cisco  Systems Inc"],
)
def test_cisco_spellings_collapse_to_one_key(raw):
    assert normalize_oem_name(raw) == "cisco"


def test_suffixes_are_stripped():
    assert normalize_oem_name("Ericsson AB Ltd") == "ericsson ab"
    assert normalize_oem_name("Nokia Networks GmbH") == "nokia networks"


def test_punctuation_is_dropped():
    assert normalize_oem_name("Hewlett-Packard") == "hewlett packard"
    assert normalize_oem_name("F5 Networks, Inc.") == "f5"


def test_internal_whitespace_collapses():
    assert normalize_oem_name("Juniper   Networks") == "juniper"


def test_a_name_that_is_only_a_suffix_survives():
    """Stripping every token would lose the identity, so the last one is kept."""
    assert normalize_oem_name("Systems") == "systems"


@pytest.mark.parametrize("empty", [None, "", "   ", ",,,"])
def test_empty_input_returns_empty_string(empty):
    assert normalize_oem_name(empty) == ""
```

- [ ] **Step 2: Run to verify it fails**

```bash
docker compose exec backend pytest tests/test_oem_registry.py -v
```

Expected: `ModuleNotFoundError: No module named 'app.notifications.oem_registry'`.

- [ ] **Step 3: Write the implementation**

Create `backend/app/notifications/oem_registry.py`:

```python
"""The OEM registry: one canonical vendor per real-world OEM, plus the aliases that map
the many spellings found in uploaded data onto it.

Deliberately separate from the normalizer in app/dedup/. That one feeds `dedup_key` and
therefore group identity - changing its behaviour would rebuild every group. This one only
decides which contact list an OEM name routes to, so it can be tuned freely.
"""

import re

# Corporate suffixes that carry no identity. Order does not matter; every token is checked.
_SUFFIX_TOKENS = frozenset(
    {
        "inc", "ltd", "llc", "corp", "corporation", "co", "gmbh", "ag", "sa", "nv", "bv",
        "plc", "pty", "technologies", "technology", "systems", "system", "networks",
        "network", "solutions", "software", "group", "holdings", "limited", "incorporated",
    }
)

_NON_ALNUM = re.compile(r"[^a-z0-9]+")
_WHITESPACE = re.compile(r"\s+")


def normalize_oem_name(raw: str | None) -> str:
    """Fold a raw OEM string down to a comparable key.

    Lowercase, punctuation to spaces, whitespace collapsed, then corporate suffix tokens
    dropped. If dropping suffixes would empty the name (someone genuinely called their
    vendor "Systems"), the last token is kept so the value stays distinguishable from an
    empty cell.
    """
    if not raw:
        return ""

    lowered = _NON_ALNUM.sub(" ", raw.lower())
    collapsed = _WHITESPACE.sub(" ", lowered).strip()
    if not collapsed:
        return ""

    tokens = collapsed.split(" ")
    kept = [token for token in tokens if token not in _SUFFIX_TOKENS]
    if not kept:
        kept = [tokens[-1]]
    return " ".join(kept)
```

- [ ] **Step 4: Run to verify it passes**

```bash
docker compose exec backend pytest tests/test_oem_registry.py -v
```

Expected: 14 passed (the two `parametrize` cases expand to 6 and 4). Note `test_punctuation_is_dropped` expects `"F5 Networks, Inc."` → `"f5"` and `test_internal_whitespace_collapses` expects `"Juniper   Networks"` → `"juniper"` — both rely on `networks` being a stripped suffix token, which it is.

- [ ] **Step 5: Verify**

```bash
docker compose exec backend pytest -v
```

Expected: 35 passed.

---

## Task 6: SPOC and OEM models + migration 0012

Purely additive — no existing table is touched, so no backup is needed.

**Files:**
- Create: `backend/app/models/spoc.py`, `backend/app/models/oem.py`, `backend/alembic/versions/0012_spoc_directory.py`
- Modify: `backend/app/models/__init__.py`
- Test: `backend/tests/test_spoc_models.py`

**Interfaces:**
- Consumes: `normalize_oem_name` from Task 5.
- Produces: `SpocType(id, key, label, scope, sort_order, is_system, created_at)`, `Spoc(id, name, email, spoc_type_id, lob_id, oem_id, is_active, created_at)`, `Oem(id, canonical_name, source, is_active, created_at, aliases)`, `OemAlias(id, oem_id, alias, normalized_alias, created_at)`. Constants `SCOPE_LOB = "lob"`, `SCOPE_OEM = "oem"`, `SPOC_SCOPES`. Consumed by Tasks 7-10, 14.

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_spoc_models.py`:

```python
import pytest
from sqlalchemy.exc import IntegrityError

from app.models.line_of_business import LineOfBusiness
from app.models.oem import Oem, OemAlias
from app.models.spoc import SCOPE_LOB, SCOPE_OEM, Spoc, SpocType


@pytest.fixture()
def lob(db):
    row = LineOfBusiness(name="Banking")
    db.add(row)
    db.flush()
    return row


@pytest.fixture()
def oem(db):
    row = Oem(canonical_name="Cisco", source="manual")
    db.add(row)
    db.flush()
    return row


@pytest.fixture()
def lob_type(db):
    row = SpocType(key="primary", label="Primary", scope=SCOPE_LOB)
    db.add(row)
    db.flush()
    return row


@pytest.fixture()
def oem_type(db):
    row = SpocType(key="vendor_support", label="Vendor Support", scope=SCOPE_OEM)
    db.add(row)
    db.flush()
    return row


def test_lob_spoc_persists(db, lob, lob_type):
    spoc = Spoc(name="Asha", email="asha@example.com", spoc_type_id=lob_type.id, lob_id=lob.id)
    db.add(spoc)
    db.flush()
    assert spoc.is_active is True
    assert spoc.oem_id is None


def test_oem_spoc_persists(db, oem, oem_type):
    spoc = Spoc(name="Ravi", email="ravi@example.com", spoc_type_id=oem_type.id, oem_id=oem.id)
    db.add(spoc)
    db.flush()
    assert spoc.lob_id is None


def test_a_spoc_cannot_have_both_sides(db, lob, oem, lob_type):
    db.add(Spoc(name="X", email="x@example.com", spoc_type_id=lob_type.id,
                lob_id=lob.id, oem_id=oem.id))
    with pytest.raises(IntegrityError):
        db.flush()


def test_a_spoc_cannot_have_neither_side(db, lob_type):
    db.add(Spoc(name="X", email="x@example.com", spoc_type_id=lob_type.id))
    with pytest.raises(IntegrityError):
        db.flush()


def test_same_email_twice_on_one_lob_and_type_is_rejected(db, lob, lob_type):
    db.add(Spoc(name="A", email="dup@example.com", spoc_type_id=lob_type.id, lob_id=lob.id))
    db.flush()
    db.add(Spoc(name="B", email="dup@example.com", spoc_type_id=lob_type.id, lob_id=lob.id))
    with pytest.raises(IntegrityError):
        db.flush()


def test_alias_normalized_value_is_unique(db, oem):
    db.add(OemAlias(oem_id=oem.id, alias="Cisco Systems", normalized_alias="cisco"))
    db.flush()
    db.add(OemAlias(oem_id=oem.id, alias="CISCO Inc", normalized_alias="cisco"))
    with pytest.raises(IntegrityError):
        db.flush()


def test_deleting_an_oem_cascades_to_its_aliases(db, oem):
    db.add(OemAlias(oem_id=oem.id, alias="Cisco", normalized_alias="cisco"))
    db.flush()
    db.delete(oem)
    db.flush()
    assert db.query(OemAlias).count() == 0
```

- [ ] **Step 2: Run to verify it fails**

```bash
docker compose exec backend pytest tests/test_spoc_models.py -v
```

Expected: `ModuleNotFoundError: No module named 'app.models.oem'`.

- [ ] **Step 3: Write the OEM model**

Create `backend/app/models/oem.py`:

```python
import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, String, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

# source: discovered (auto-created from an uploaded value) | manual (an admin typed it)
SOURCE_DISCOVERED = "discovered"
SOURCE_MANUAL = "manual"


class Oem(Base):
    """One real-world equipment or software vendor.

    OEM names reach the platform three ways - inventory `hardware_make_oem`, inventory
    `oem_application`, and the scan-derived `vulnerability_group.oem_vendor` - each spelled
    differently. This table is the single canonical entry those spellings resolve to
    through OemAlias, and it is what an OEM SPOC hangs off.

    OEM SPOCs are global: one contact list per OEM, shared by every LOB.
    """

    __tablename__ = "oem"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    canonical_name: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    source: Mapped[str] = mapped_column(String(16), default=SOURCE_MANUAL)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    aliases: Mapped[list["OemAlias"]] = relationship(
        back_populates="oem", cascade="all, delete-orphan"
    )


class OemAlias(Base):
    """A spelling of an OEM name seen in uploaded data, mapped to its canonical Oem.

    `normalized_alias` is normalize_oem_name(alias) and carries the unique index, so lookup
    from any raw value is one indexed query. Every Oem gets an alias row for its own
    canonical name at creation, which keeps that lookup the only code path.
    """

    __tablename__ = "oem_alias"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    oem_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("oem.id", ondelete="CASCADE"), index=True
    )
    alias: Mapped[str] = mapped_column(String(255))
    normalized_alias: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    oem: Mapped["Oem"] = relationship(back_populates="aliases")
```

- [ ] **Step 4: Write the SPOC model**

Create `backend/app/models/spoc.py`:

```python
import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

# A SpocType belongs to one side of the directory. LOB-scoped types describe people inside
# a line of business; OEM-scoped types describe contacts at a vendor. Keeping them separate
# stops a "Vendor Support" contact from being attachable to a LOB.
SCOPE_LOB = "lob"
SCOPE_OEM = "oem"
SPOC_SCOPES: tuple[str, ...] = (SCOPE_LOB, SCOPE_OEM)


class SpocType(Base):
    """An admin-defined kind of contact, e.g. Primary, Escalation, Vendor Support.

    Types are what the notification templates route on: a template names which type IDs go
    in To and which go in Cc, so changing who gets mail is a directory edit, not a code
    change. Seeded types are is_system=True and cannot be deleted.
    """

    __tablename__ = "spoc_type"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    key: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    label: Mapped[str] = mapped_column(String(128))
    scope: Mapped[str] = mapped_column(String(8), index=True)
    sort_order: Mapped[int] = mapped_column(Integer, default=0)
    is_system: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(f"scope IN ('{SCOPE_LOB}', '{SCOPE_OEM}')", name="ck_spoc_type_scope"),
    )


class Spoc(Base):
    """A single point of contact - either for a LOB or for an OEM, never both.

    The CHECK constraint enforces exactly one side. That the type's scope matches the side
    actually set is an application-level rule (see app/api/routes/spocs.py), because the
    check would otherwise need a subquery.
    """

    __tablename__ = "spoc"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(String(255))
    email: Mapped[str] = mapped_column(String(255), index=True)
    spoc_type_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("spoc_type.id"), index=True
    )
    lob_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("line_of_business.id"), nullable=True, index=True
    )
    oem_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("oem.id"), nullable=True, index=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    __table_args__ = (
        CheckConstraint(
            "(lob_id IS NOT NULL) <> (oem_id IS NOT NULL)", name="ck_spoc_exactly_one_side"
        ),
        UniqueConstraint(
            "lob_id", "oem_id", "email", "spoc_type_id", name="uq_spoc_target_email_type"
        ),
    )
```

- [ ] **Step 5: Register the models**

In `backend/app/models/__init__.py`, add these imports below the existing ones:

```python
from app.models.oem import Oem, OemAlias
from app.models.spoc import Spoc, SpocType
```

and add `"Oem"`, `"OemAlias"`, `"Spoc"`, `"SpocType"` to `__all__`. Alembic autogenerate and the test harness both read `Base.metadata`, so a model missing from this file silently will not get a table.

- [ ] **Step 6: Write the migration**

Create `backend/alembic/versions/0012_spoc_directory.py`:

```python
"""SPOC directory: spoc_type, oem, oem_alias, spoc

Purely additive. `vulnerability_group.owner` is left alone - it stays the inventory-derived
owner label, it is simply no longer what email routing reads.

Seeds five system SPOC types so a fresh install can send mail without configuration.

Revision ID: 0012
Revises: 0011
"""

import uuid

import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None

_SEEDED_TYPES = [
    ("primary", "Primary", "lob", 0),
    ("secondary", "Secondary", "lob", 1),
    ("escalation", "Escalation", "lob", 2),
    ("vendor_support", "Vendor Support", "oem", 0),
    ("account_manager", "Account Manager", "oem", 1),
]


def upgrade() -> None:
    op.create_table(
        "spoc_type",
        sa.Column("id", sa.dialects.postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("key", sa.String(64), nullable=False),
        sa.Column("label", sa.String(128), nullable=False),
        sa.Column("scope", sa.String(8), nullable=False),
        sa.Column("sort_order", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("is_system", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.CheckConstraint("scope IN ('lob', 'oem')", name="ck_spoc_type_scope"),
    )
    op.create_index("ix_spoc_type_key", "spoc_type", ["key"], unique=True)
    op.create_index("ix_spoc_type_scope", "spoc_type", ["scope"])

    op.create_table(
        "oem",
        sa.Column("id", sa.dialects.postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("canonical_name", sa.String(255), nullable=False),
        sa.Column("source", sa.String(16), nullable=False, server_default="manual"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_oem_canonical_name", "oem", ["canonical_name"], unique=True)

    op.create_table(
        "oem_alias",
        sa.Column("id", sa.dialects.postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "oem_id",
            sa.dialects.postgresql.UUID(as_uuid=True),
            sa.ForeignKey("oem.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("alias", sa.String(255), nullable=False),
        sa.Column("normalized_alias", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_oem_alias_oem_id", "oem_alias", ["oem_id"])
    op.create_index(
        "ix_oem_alias_normalized_alias", "oem_alias", ["normalized_alias"], unique=True
    )

    op.create_table(
        "spoc",
        sa.Column("id", sa.dialects.postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("email", sa.String(255), nullable=False),
        sa.Column(
            "spoc_type_id",
            sa.dialects.postgresql.UUID(as_uuid=True),
            sa.ForeignKey("spoc_type.id"),
            nullable=False,
        ),
        sa.Column(
            "lob_id",
            sa.dialects.postgresql.UUID(as_uuid=True),
            sa.ForeignKey("line_of_business.id"),
            nullable=True,
        ),
        sa.Column(
            "oem_id",
            sa.dialects.postgresql.UUID(as_uuid=True),
            sa.ForeignKey("oem.id"),
            nullable=True,
        ),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.CheckConstraint(
            "(lob_id IS NOT NULL) <> (oem_id IS NOT NULL)", name="ck_spoc_exactly_one_side"
        ),
        sa.UniqueConstraint(
            "lob_id", "oem_id", "email", "spoc_type_id", name="uq_spoc_target_email_type"
        ),
    )
    op.create_index("ix_spoc_email", "spoc", ["email"])
    op.create_index("ix_spoc_type_id", "spoc", ["spoc_type_id"])
    op.create_index("ix_spoc_lob_id", "spoc", ["lob_id"])
    op.create_index("ix_spoc_oem_id", "spoc", ["oem_id"])

    op.bulk_insert(
        sa.table(
            "spoc_type",
            sa.column("id", sa.dialects.postgresql.UUID(as_uuid=True)),
            sa.column("key", sa.String),
            sa.column("label", sa.String),
            sa.column("scope", sa.String),
            sa.column("sort_order", sa.Integer),
            sa.column("is_system", sa.Boolean),
        ),
        [
            {
                "id": uuid.uuid4(),
                "key": key,
                "label": label,
                "scope": scope,
                "sort_order": order,
                "is_system": True,
            }
            for key, label, scope, order in _SEEDED_TYPES
        ],
    )


def downgrade() -> None:
    op.drop_table("spoc")
    op.drop_table("oem_alias")
    op.drop_table("oem")
    op.drop_table("spoc_type")
```

- [ ] **Step 7: Run the tests**

Drop the test database so the new tables are built:

```bash
docker compose exec db psql -U vuln -d postgres -c "DROP DATABASE IF EXISTS vuln_platform_test"
```

```bash
docker compose restart backend && sleep 5 && docker compose exec backend pytest tests/test_spoc_models.py -v
```

Expected: 7 passed. If the two `IntegrityError` tests instead raise `ProgrammingError`, the CHECK constraint name or expression is wrong — read the error and fix the model.

- [ ] **Step 8: Run the migration and verify the seed**

```bash
docker compose exec backend alembic upgrade head
```

```bash
docker compose exec db psql -U vuln -d vuln_platform -c "SELECT key, label, scope, is_system FROM spoc_type ORDER BY scope, sort_order"
```

Expected: 5 rows — three `lob`-scoped, two `oem`-scoped, all `is_system = t`.

- [ ] **Step 9: Verify**

```bash
docker compose exec backend pytest -v
```

Expected: 42 passed.

---

## Task 7: OEM resolution and discovery

**Files:**
- Modify: `backend/app/notifications/oem_registry.py`
- Test: `backend/tests/test_oem_discovery.py`

**Interfaces:**
- Consumes: `Oem`, `OemAlias` from Task 6; `normalize_oem_name` from Task 5.
- Produces:
  - `resolve_oem(db: Session, raw_name: str | None) -> Oem | None`
  - `create_oem_with_alias(db: Session, canonical_name: str, source: str) -> Oem`
  - `add_alias(db: Session, oem: Oem, alias: str) -> OemAlias`
  - `UnmappedOem` dataclass with `value: str`, `normalized: str`, `occurrences: int`, `lobs: list[str]`
  - `discover_unmapped_oems(db: Session, lob_id: uuid.UUID | None = None) -> list[UnmappedOem]`

  Consumed by Task 10 (routes), Task 14 (`resolve_recipients`), Task 21 (LOB workspace).

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_oem_discovery.py`:

```python
import uuid

from app.models.inventory_import import InventoryImport, InventoryRecord
from app.models.line_of_business import LineOfBusiness
from app.models.oem import Oem
from app.models.vulnerability_group import VulnerabilityGroup
from app.notifications.oem_registry import (
    add_alias,
    create_oem_with_alias,
    discover_unmapped_oems,
    resolve_oem,
)


def test_create_oem_also_creates_its_own_alias(db):
    oem = create_oem_with_alias(db, "Cisco Systems, Inc.", source="manual")
    db.flush()
    assert [a.normalized_alias for a in oem.aliases] == ["cisco"]


def test_resolve_finds_an_oem_by_any_spelling(db):
    oem = create_oem_with_alias(db, "Cisco", source="manual")
    db.flush()
    assert resolve_oem(db, "CISCO Systems Inc.").id == oem.id
    assert resolve_oem(db, "  cisco  ").id == oem.id


def test_resolve_returns_none_for_an_unknown_name(db):
    create_oem_with_alias(db, "Cisco", source="manual")
    db.flush()
    assert resolve_oem(db, "Ericsson") is None


def test_resolve_returns_none_for_empty_input(db):
    assert resolve_oem(db, None) is None
    assert resolve_oem(db, "") is None


def test_add_alias_routes_a_new_spelling_to_an_existing_oem(db):
    oem = create_oem_with_alias(db, "Hewlett Packard", source="manual")
    db.flush()
    assert resolve_oem(db, "HPE") is None
    add_alias(db, oem, "HPE")
    db.flush()
    assert resolve_oem(db, "hpe").id == oem.id


def _seed_inventory(db, lob_name, oem_value):
    lob = LineOfBusiness(name=lob_name)
    db.add(lob)
    db.flush()
    imp = InventoryImport(
        lob_id=lob.id, filename="i.csv", file_format="csv", storage_path="/tmp/i.csv"
    )
    db.add(imp)
    db.flush()
    db.add(
        InventoryRecord(
            inventory_import_id=imp.id,
            host_identifier="h1",
            row={},
            mapped_fields={"hardware_make_oem": oem_value},
        )
    )
    db.flush()
    return lob


def test_discovery_surfaces_an_unregistered_inventory_oem(db):
    _seed_inventory(db, "Banking", "Ericsson AB")
    found = discover_unmapped_oems(db)
    assert [u.value for u in found] == ["Ericsson AB"]
    assert found[0].normalized == "ericsson"
    assert found[0].occurrences == 1
    assert found[0].lobs == ["Banking"]


def test_discovery_skips_names_already_in_the_registry(db):
    _seed_inventory(db, "Banking", "Cisco Systems")
    create_oem_with_alias(db, "Cisco", source="manual")
    db.flush()
    assert discover_unmapped_oems(db) == []


def test_discovery_includes_scan_derived_oem_vendor(db):
    db.add(
        VulnerabilityGroup(
            dedup_key="dk", group_key="dk::Telecom", node_type="router",
            vulnerability_name="v", lob="Telecom", max_severity="high",
            oem_vendor="openbsd",
        )
    )
    db.flush()
    found = discover_unmapped_oems(db)
    assert [u.value for u in found] == ["openbsd"]
    assert found[0].lobs == ["Telecom"]


def test_discovery_merges_spellings_and_counts_them(db):
    _seed_inventory(db, "Banking", "Ericsson AB")
    _seed_inventory(db, "Telecom", "ericsson")
    found = discover_unmapped_oems(db)
    assert len(found) == 1
    assert found[0].occurrences == 2
    assert sorted(found[0].lobs) == ["Banking", "Telecom"]


def test_discovery_can_be_scoped_to_one_lob(db):
    banking = _seed_inventory(db, "Banking", "Ericsson AB")
    _seed_inventory(db, "Telecom", "Nokia")
    found = discover_unmapped_oems(db, lob_id=banking.id)
    assert [u.normalized for u in found] == ["ericsson"]


def test_discovery_ignores_blank_values(db):
    _seed_inventory(db, "Banking", "")
    _seed_inventory(db, "Telecom", "   ")
    assert discover_unmapped_oems(db) == []


def test_discovery_scoped_to_an_unknown_lob_is_empty(db):
    _seed_inventory(db, "Banking", "Ericsson")
    assert discover_unmapped_oems(db, lob_id=uuid.uuid4()) == []
```

- [ ] **Step 2: Run to verify it fails**

```bash
docker compose exec backend pytest tests/test_oem_discovery.py -v
```

Expected: `ImportError: cannot import name 'add_alias' from 'app.notifications.oem_registry'`.

- [ ] **Step 3: Write the implementation**

Append to `backend/app/notifications/oem_registry.py`:

```python
import uuid
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.inventory_import import InventoryImport, InventoryRecord
from app.models.line_of_business import LineOfBusiness
from app.models.oem import SOURCE_MANUAL, Oem, OemAlias
from app.models.vulnerability_group import VulnerabilityGroup

# The inventory template keys that carry an OEM name. Both are real, and they mean
# different things - equipment vendor versus application vendor - but for contact routing
# either one identifies the same company. See migration 0010's docstring.
INVENTORY_OEM_FIELD_KEYS = ("hardware_make_oem", "oem_application")


def resolve_oem(db: Session, raw_name: str | None) -> Oem | None:
    """Find the canonical Oem for any spelling, or None when it is not registered."""
    key = normalize_oem_name(raw_name)
    if not key:
        return None
    return db.scalars(
        select(Oem).join(OemAlias).where(OemAlias.normalized_alias == key)
    ).one_or_none()


def create_oem_with_alias(db: Session, canonical_name: str, source: str = SOURCE_MANUAL) -> Oem:
    """Create an Oem together with the alias row for its own name.

    Every Oem must have an alias for itself, otherwise resolve_oem - which only looks at
    oem_alias - would never find it. Creating both here is what keeps that invariant.
    """
    oem = Oem(canonical_name=canonical_name.strip(), source=source)
    db.add(oem)
    db.flush()
    add_alias(db, oem, canonical_name)
    return oem


def add_alias(db: Session, oem: Oem, alias: str) -> OemAlias:
    row = OemAlias(
        oem_id=oem.id, alias=alias.strip(), normalized_alias=normalize_oem_name(alias)
    )
    db.add(row)
    return row


@dataclass
class UnmappedOem:
    """An OEM spelling present in uploaded data that no alias resolves."""

    value: str
    normalized: str
    occurrences: int = 0
    lobs: list[str] = field(default_factory=list)


def discover_unmapped_oems(
    db: Session, lob_id: uuid.UUID | None = None
) -> list[UnmappedOem]:
    """Every OEM name in inventory records and scan-derived groups with no registry entry.

    Spellings that normalize to the same key are merged into one row - the first spelling
    seen becomes the displayed `value` - so the admin maps a company once, not once per
    variant. Results are sorted by occurrence count descending, then by value, so the
    names worth mapping first are at the top.
    """
    known = {row for row in db.scalars(select(OemAlias.normalized_alias)).all()}
    buckets: dict[str, UnmappedOem] = {}

    def record(raw: str | None, lob_name: str | None) -> None:
        key = normalize_oem_name(raw)
        if not key or key in known:
            return
        bucket = buckets.get(key)
        if bucket is None:
            bucket = UnmappedOem(value=(raw or "").strip(), normalized=key)
            buckets[key] = bucket
        bucket.occurrences += 1
        if lob_name and lob_name not in bucket.lobs:
            bucket.lobs.append(lob_name)

    inventory = (
        select(InventoryRecord.mapped_fields, LineOfBusiness.name)
        .join(InventoryImport, InventoryRecord.inventory_import_id == InventoryImport.id)
        .join(LineOfBusiness, InventoryImport.lob_id == LineOfBusiness.id)
    )
    if lob_id is not None:
        inventory = inventory.where(InventoryImport.lob_id == lob_id)
    for mapped_fields, lob_name in db.execute(inventory).all():
        for field_key in INVENTORY_OEM_FIELD_KEYS:
            record((mapped_fields or {}).get(field_key), lob_name)

    groups = select(VulnerabilityGroup.oem_vendor, VulnerabilityGroup.lob).where(
        VulnerabilityGroup.oem_vendor.isnot(None)
    )
    if lob_id is not None:
        lob_name = db.scalar(select(LineOfBusiness.name).where(LineOfBusiness.id == lob_id))
        if lob_name is None:
            groups = groups.where(sa_false())
        else:
            groups = groups.where(VulnerabilityGroup.lob == lob_name)
    for oem_vendor, lob_name in db.execute(groups).all():
        record(oem_vendor, lob_name)

    return sorted(buckets.values(), key=lambda u: (-u.occurrences, u.value))
```

Add `from sqlalchemy import false as sa_false` to the imports at the top of the appended block. Merge the two import sections rather than leaving two `from sqlalchemy import ...` lines — the file must have one import block at the top.

- [ ] **Step 4: Run to verify it passes**

```bash
docker compose exec backend pytest tests/test_oem_discovery.py -v
```

Expected: 12 passed.

- [ ] **Step 5: Verify**

```bash
docker compose exec backend pytest -v
```

Expected: 54 passed.

---

## Task 8: `/api/spoc-types`

**Files:**
- Create: `backend/app/schemas/spocs.py`, `backend/app/api/routes/spocs.py`
- Modify: `backend/app/main.py`
- Test: `backend/tests/test_spoc_type_routes.py`

**Interfaces:**
- Consumes: `SpocType`, `Spoc`, `SPOC_SCOPES` from Task 6.
- Produces: schemas `SpocTypeOut`, `SpocTypeCreate`, `SpocTypeUpdate` in `app/schemas/spocs.py`; router at `/api/spoc-types`. Task 9 adds `/api/spocs` to the same route module and the same schema file.

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_spoc_type_routes.py`:

```python
from app.models.line_of_business import LineOfBusiness
from app.models.spoc import SCOPE_LOB, SCOPE_OEM, Spoc, SpocType


def test_create_generates_a_slug_key(client):
    response = client.post(
        "/api/spoc-types", json={"label": "Security Owner", "scope": SCOPE_LOB}
    )
    assert response.status_code == 201
    body = response.json()
    assert body["key"] == "security_owner"
    assert body["is_system"] is False


def test_create_rejects_an_unknown_scope(client):
    response = client.post("/api/spoc-types", json={"label": "X", "scope": "team"})
    assert response.status_code == 422


def test_create_rejects_a_blank_label(client):
    response = client.post("/api/spoc-types", json={"label": "   ", "scope": SCOPE_LOB})
    assert response.status_code == 422


def test_duplicate_label_in_the_same_scope_is_rejected(client):
    client.post("/api/spoc-types", json={"label": "Owner", "scope": SCOPE_LOB})
    response = client.post("/api/spoc-types", json={"label": "Owner", "scope": SCOPE_LOB})
    assert response.status_code == 400


def test_list_filters_by_scope(client, db):
    db.add_all(
        [
            SpocType(key="a", label="A", scope=SCOPE_LOB),
            SpocType(key="b", label="B", scope=SCOPE_OEM),
        ]
    )
    db.flush()
    lob_types = client.get("/api/spoc-types", params={"scope": SCOPE_LOB}).json()
    assert [t["key"] for t in lob_types] == ["a"]


def test_update_changes_the_label_but_not_the_key(client):
    created = client.post(
        "/api/spoc-types", json={"label": "Owner", "scope": SCOPE_LOB}
    ).json()
    response = client.patch(f"/api/spoc-types/{created['id']}", json={"label": "Lead"})
    assert response.status_code == 200
    assert response.json()["label"] == "Lead"
    assert response.json()["key"] == "owner"


def test_delete_works_when_unreferenced(client):
    created = client.post(
        "/api/spoc-types", json={"label": "Temp", "scope": SCOPE_LOB}
    ).json()
    assert client.delete(f"/api/spoc-types/{created['id']}").status_code == 204


def test_delete_is_blocked_while_a_spoc_uses_the_type(client, db):
    created = client.post(
        "/api/spoc-types", json={"label": "Used", "scope": SCOPE_LOB}
    ).json()
    lob = LineOfBusiness(name="Banking")
    db.add(lob)
    db.flush()
    db.add(Spoc(name="A", email="a@example.com", spoc_type_id=created["id"], lob_id=lob.id))
    db.flush()
    response = client.delete(f"/api/spoc-types/{created['id']}")
    assert response.status_code == 409
    assert "1" in response.json()["detail"]


def test_system_types_cannot_be_deleted(client, db):
    seeded = SpocType(key="primary", label="Primary", scope=SCOPE_LOB, is_system=True)
    db.add(seeded)
    db.flush()
    assert client.delete(f"/api/spoc-types/{seeded.id}").status_code == 409
```

- [ ] **Step 2: Run to verify it fails**

```bash
docker compose exec backend pytest tests/test_spoc_type_routes.py -v
```

Expected: every test 404s — the router does not exist yet.

- [ ] **Step 3: Write the schemas**

Create `backend/app/schemas/spocs.py`:

```python
import re
import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, field_validator

from app.models.spoc import SPOC_SCOPES

_NON_SLUG = re.compile(r"[^a-z0-9]+")


def slugify(label: str) -> str:
    return _NON_SLUG.sub("_", label.strip().lower()).strip("_")


class SpocTypeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    key: str
    label: str
    scope: str
    sort_order: int
    is_system: bool
    created_at: datetime


class SpocTypeCreate(BaseModel):
    label: str
    scope: str
    sort_order: int = 0

    @field_validator("label")
    @classmethod
    def _label_not_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("label must not be blank")
        return stripped

    @field_validator("scope")
    @classmethod
    def _known_scope(cls, value: str) -> str:
        if value not in SPOC_SCOPES:
            raise ValueError(f"scope must be one of {SPOC_SCOPES}")
        return value


class SpocTypeUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str | None = None
    sort_order: int | None = None

    @field_validator("label")
    @classmethod
    def _label_not_blank(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("label must not be blank")
        return value.strip() if value is not None else None
```

`scope` is absent from `SpocTypeUpdate` on purpose: flipping a type's scope would orphan every SPOC attached through it.

- [ ] **Step 4: Write the routes**

Create `backend/app/api/routes/spocs.py`:

```python
"""SPOC directory routes: contact types, and the contacts themselves.

Both live in one module because they are one admin screen and one mental model - a type is
only meaningful as the shape of a contact.
"""

import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.spoc import Spoc, SpocType
from app.schemas.spocs import (
    SpocTypeCreate,
    SpocTypeOut,
    SpocTypeUpdate,
    slugify,
)

router = APIRouter(prefix="/api", tags=["spocs"])


@router.get("/spoc-types", response_model=list[SpocTypeOut])
def list_spoc_types(
    scope: str | None = None, db: Session = Depends(get_db)
) -> list[SpocTypeOut]:
    query = db.query(SpocType)
    if scope:
        query = query.filter(SpocType.scope == scope)
    rows = query.order_by(
        SpocType.scope.asc(), SpocType.sort_order.asc(), SpocType.label.asc()
    ).all()
    return [SpocTypeOut.model_validate(row) for row in rows]


@router.post("/spoc-types", response_model=SpocTypeOut, status_code=201)
def create_spoc_type(payload: SpocTypeCreate, db: Session = Depends(get_db)) -> SpocTypeOut:
    key = slugify(payload.label)
    if not key:
        raise HTTPException(status_code=422, detail="label must contain a letter or digit")
    if db.query(SpocType).filter(SpocType.key == key).one_or_none() is not None:
        raise HTTPException(status_code=400, detail="A SPOC type with this name already exists")

    row = SpocType(
        key=key, label=payload.label, scope=payload.scope, sort_order=payload.sort_order
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return SpocTypeOut.model_validate(row)


@router.patch("/spoc-types/{type_id}", response_model=SpocTypeOut)
def update_spoc_type(
    type_id: uuid.UUID, payload: SpocTypeUpdate, db: Session = Depends(get_db)
) -> SpocTypeOut:
    row = db.get(SpocType, type_id)
    if row is None:
        raise HTTPException(status_code=404, detail="SPOC type not found")

    for key, value in payload.model_dump(exclude_unset=True).items():
        setattr(row, key, value)

    db.commit()
    db.refresh(row)
    return SpocTypeOut.model_validate(row)


@router.delete("/spoc-types/{type_id}", status_code=204)
def delete_spoc_type(type_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    """Blocked while contacts reference the type - silently reassigning them would change
    who gets email without anyone asking for it."""
    row = db.get(SpocType, type_id)
    if row is None:
        raise HTTPException(status_code=404, detail="SPOC type not found")
    if row.is_system:
        raise HTTPException(status_code=409, detail="Seeded SPOC types cannot be deleted")

    in_use = db.query(Spoc).filter(Spoc.spoc_type_id == type_id).count()
    if in_use:
        raise HTTPException(
            status_code=409,
            detail=f"{in_use} contact(s) still use this type - reassign them first",
        )

    db.delete(row)
    db.commit()
```

- [ ] **Step 5: Register the router**

In `backend/app/main.py`, add `spocs` to the `from app.api.routes import (...)` list and add below the other `include_router` calls:

```python
app.include_router(spocs.router)
```

- [ ] **Step 6: Run to verify it passes**

```bash
docker compose exec backend pytest tests/test_spoc_type_routes.py -v
```

Expected: 9 passed.

- [ ] **Step 7: Verify**

```bash
docker compose restart backend && sleep 5 && curl -s http://localhost:8000/api/spoc-types | head -c 400
```

Expected: the five seeded types from Task 6.

---

## Task 9: `/api/spocs`

**Files:**
- Modify: `backend/app/schemas/spocs.py`, `backend/app/api/routes/spocs.py`
- Test: `backend/tests/test_spoc_routes.py`

**Interfaces:**
- Consumes: everything from Task 8.
- Produces: `SpocOut` (adds read-only `spoc_type_label`, `spoc_type_key`, `scope`, `lob_name`, `oem_name`), `SpocCreate`, `SpocUpdate`; endpoints `GET/POST /api/spocs`, `PATCH/DELETE /api/spocs/{spoc_id}`.

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_spoc_routes.py`:

```python
import pytest

from app.models.line_of_business import LineOfBusiness
from app.models.oem import Oem
from app.models.spoc import SCOPE_LOB, SCOPE_OEM, SpocType


@pytest.fixture()
def fixtures(db):
    lob = LineOfBusiness(name="Banking")
    oem = Oem(canonical_name="Cisco", source="manual")
    lob_type = SpocType(key="primary", label="Primary", scope=SCOPE_LOB)
    oem_type = SpocType(key="vendor", label="Vendor Support", scope=SCOPE_OEM)
    db.add_all([lob, oem, lob_type, oem_type])
    db.flush()
    return {"lob": lob, "oem": oem, "lob_type": lob_type, "oem_type": oem_type}


def test_create_a_lob_spoc(client, fixtures):
    response = client.post(
        "/api/spocs",
        json={
            "name": "Asha",
            "email": "Asha@Example.COM",
            "spoc_type_id": str(fixtures["lob_type"].id),
            "lob_id": str(fixtures["lob"].id),
        },
    )
    assert response.status_code == 201
    body = response.json()
    assert body["email"] == "asha@example.com", "email must be stored lowercase"
    assert body["scope"] == SCOPE_LOB
    assert body["lob_name"] == "Banking"
    assert body["spoc_type_label"] == "Primary"


def test_create_an_oem_spoc(client, fixtures):
    response = client.post(
        "/api/spocs",
        json={
            "name": "Ravi",
            "email": "ravi@example.com",
            "spoc_type_id": str(fixtures["oem_type"].id),
            "oem_id": str(fixtures["oem"].id),
        },
    )
    assert response.status_code == 201
    assert response.json()["oem_name"] == "Cisco"


def test_a_lob_scoped_type_cannot_be_used_on_an_oem(client, fixtures):
    response = client.post(
        "/api/spocs",
        json={
            "name": "Wrong",
            "email": "w@example.com",
            "spoc_type_id": str(fixtures["lob_type"].id),
            "oem_id": str(fixtures["oem"].id),
        },
    )
    assert response.status_code == 400
    assert "scope" in response.json()["detail"].lower()


def test_an_oem_scoped_type_cannot_be_used_on_a_lob(client, fixtures):
    response = client.post(
        "/api/spocs",
        json={
            "name": "Wrong",
            "email": "w@example.com",
            "spoc_type_id": str(fixtures["oem_type"].id),
            "lob_id": str(fixtures["lob"].id),
        },
    )
    assert response.status_code == 400


def test_both_sides_at_once_is_rejected(client, fixtures):
    response = client.post(
        "/api/spocs",
        json={
            "name": "Wrong", "email": "w@example.com",
            "spoc_type_id": str(fixtures["lob_type"].id),
            "lob_id": str(fixtures["lob"].id), "oem_id": str(fixtures["oem"].id),
        },
    )
    assert response.status_code == 422


def test_neither_side_is_rejected(client, fixtures):
    response = client.post(
        "/api/spocs",
        json={"name": "W", "email": "w@example.com",
              "spoc_type_id": str(fixtures["lob_type"].id)},
    )
    assert response.status_code == 422


def test_a_malformed_email_is_rejected(client, fixtures):
    response = client.post(
        "/api/spocs",
        json={"name": "W", "email": "not-an-email",
              "spoc_type_id": str(fixtures["lob_type"].id),
              "lob_id": str(fixtures["lob"].id)},
    )
    assert response.status_code == 422


def test_duplicate_contact_is_rejected(client, fixtures):
    payload = {
        "name": "Asha", "email": "asha@example.com",
        "spoc_type_id": str(fixtures["lob_type"].id), "lob_id": str(fixtures["lob"].id),
    }
    assert client.post("/api/spocs", json=payload).status_code == 201
    assert client.post("/api/spocs", json=payload).status_code == 400


def test_list_filters_by_lob(client, fixtures):
    client.post("/api/spocs", json={
        "name": "Asha", "email": "asha@example.com",
        "spoc_type_id": str(fixtures["lob_type"].id), "lob_id": str(fixtures["lob"].id)})
    client.post("/api/spocs", json={
        "name": "Ravi", "email": "ravi@example.com",
        "spoc_type_id": str(fixtures["oem_type"].id), "oem_id": str(fixtures["oem"].id)})

    by_lob = client.get("/api/spocs", params={"lob_id": str(fixtures["lob"].id)}).json()
    assert [s["name"] for s in by_lob] == ["Asha"]

    by_scope = client.get("/api/spocs", params={"scope": SCOPE_OEM}).json()
    assert [s["name"] for s in by_scope] == ["Ravi"]


def test_deactivate_then_filter(client, fixtures):
    created = client.post("/api/spocs", json={
        "name": "Asha", "email": "asha@example.com",
        "spoc_type_id": str(fixtures["lob_type"].id),
        "lob_id": str(fixtures["lob"].id)}).json()
    client.patch(f"/api/spocs/{created['id']}", json={"is_active": False})
    active = client.get("/api/spocs", params={"is_active": True}).json()
    assert active == []


def test_delete(client, fixtures):
    created = client.post("/api/spocs", json={
        "name": "Asha", "email": "asha@example.com",
        "spoc_type_id": str(fixtures["lob_type"].id),
        "lob_id": str(fixtures["lob"].id)}).json()
    assert client.delete(f"/api/spocs/{created['id']}").status_code == 204
    assert client.get("/api/spocs").json() == []
```

- [ ] **Step 2: Run to verify it fails**

```bash
docker compose exec backend pytest tests/test_spoc_routes.py -v
```

Expected: 404s on every call.

- [ ] **Step 3: Add the schemas**

Append to `backend/app/schemas/spocs.py`:

```python
class SpocOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    email: str
    spoc_type_id: uuid.UUID
    lob_id: uuid.UUID | None
    oem_id: uuid.UUID | None
    is_active: bool
    created_at: datetime
    # Denormalised for display - the directory table would otherwise need three lookups
    # per row. Populated by the route, never written.
    spoc_type_key: str
    spoc_type_label: str
    scope: str
    lob_name: str | None = None
    oem_name: str | None = None


class SpocCreate(BaseModel):
    name: str
    email: EmailStr
    spoc_type_id: uuid.UUID
    lob_id: uuid.UUID | None = None
    oem_id: uuid.UUID | None = None

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("name must not be blank")
        return stripped

    @field_validator("oem_id")
    @classmethod
    def _exactly_one_side(cls, oem_id, info):
        lob_id = info.data.get("lob_id")
        if (lob_id is None) == (oem_id is None):
            raise ValueError("set exactly one of lob_id or oem_id")
        return oem_id


class SpocUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = None
    email: EmailStr | None = None
    spoc_type_id: uuid.UUID | None = None
    is_active: bool | None = None
```

`lob_id` and `oem_id` are absent from `SpocUpdate`: moving a contact between a LOB and an OEM is a delete plus a create, not an edit, because the type would have to change with it.

`EmailStr` requires the `email-validator` package. Add `email-validator>=2.2` to `backend/requirements.txt` and to the `dependencies` list in `pyproject.toml`, then reinstall:

```bash
docker compose exec backend pip install -r requirements.txt
```

- [ ] **Step 4: Add the routes**

Append to `backend/app/api/routes/spocs.py`. Extend the existing imports with `LineOfBusiness` (from `app.models.line_of_business`), `Oem` (from `app.models.oem`), `SCOPE_LOB` and `SCOPE_OEM` (from `app.models.spoc`), and `SpocCreate`, `SpocOut`, `SpocUpdate` (from `app.schemas.spocs`):

```python
def _to_out(spoc: Spoc, spoc_type: SpocType, lob_name: str | None, oem_name: str | None):
    return SpocOut(
        id=spoc.id,
        name=spoc.name,
        email=spoc.email,
        spoc_type_id=spoc.spoc_type_id,
        lob_id=spoc.lob_id,
        oem_id=spoc.oem_id,
        is_active=spoc.is_active,
        created_at=spoc.created_at,
        spoc_type_key=spoc_type.key,
        spoc_type_label=spoc_type.label,
        scope=spoc_type.scope,
        lob_name=lob_name,
        oem_name=oem_name,
    )


def _load_out(db: Session, spoc: Spoc) -> SpocOut:
    spoc_type = db.get(SpocType, spoc.spoc_type_id)
    lob_name = (
        db.get(LineOfBusiness, spoc.lob_id).name if spoc.lob_id is not None else None
    )
    oem_name = db.get(Oem, spoc.oem_id).canonical_name if spoc.oem_id is not None else None
    return _to_out(spoc, spoc_type, lob_name, oem_name)


@router.get("/spocs", response_model=list[SpocOut])
def list_spocs(
    lob_id: uuid.UUID | None = None,
    oem_id: uuid.UUID | None = None,
    scope: str | None = None,
    is_active: bool | None = None,
    db: Session = Depends(get_db),
) -> list[SpocOut]:
    query = (
        db.query(Spoc, SpocType, LineOfBusiness.name, Oem.canonical_name)
        .join(SpocType, Spoc.spoc_type_id == SpocType.id)
        .outerjoin(LineOfBusiness, Spoc.lob_id == LineOfBusiness.id)
        .outerjoin(Oem, Spoc.oem_id == Oem.id)
    )
    if lob_id is not None:
        query = query.filter(Spoc.lob_id == lob_id)
    if oem_id is not None:
        query = query.filter(Spoc.oem_id == oem_id)
    if scope:
        query = query.filter(SpocType.scope == scope)
    if is_active is not None:
        query = query.filter(Spoc.is_active.is_(is_active))

    rows = query.order_by(SpocType.sort_order.asc(), Spoc.name.asc()).all()
    return [_to_out(spoc, spoc_type, lob_name, oem_name)
            for spoc, spoc_type, lob_name, oem_name in rows]


@router.post("/spocs", response_model=SpocOut, status_code=201)
def create_spoc(payload: SpocCreate, db: Session = Depends(get_db)) -> SpocOut:
    spoc_type = db.get(SpocType, payload.spoc_type_id)
    if spoc_type is None:
        raise HTTPException(status_code=404, detail="SPOC type not found")

    side = SCOPE_LOB if payload.lob_id is not None else SCOPE_OEM
    if spoc_type.scope != side:
        raise HTTPException(
            status_code=400,
            detail=f"SPOC type '{spoc_type.label}' has scope '{spoc_type.scope}' "
            f"and cannot be attached to a {side}",
        )

    if payload.lob_id is not None and db.get(LineOfBusiness, payload.lob_id) is None:
        raise HTTPException(status_code=404, detail="LOB not found")
    if payload.oem_id is not None and db.get(Oem, payload.oem_id) is None:
        raise HTTPException(status_code=404, detail="OEM not found")

    email = payload.email.lower()
    clash = (
        db.query(Spoc)
        .filter(
            Spoc.lob_id == payload.lob_id,
            Spoc.oem_id == payload.oem_id,
            Spoc.email == email,
            Spoc.spoc_type_id == payload.spoc_type_id,
        )
        .one_or_none()
    )
    if clash is not None:
        raise HTTPException(
            status_code=400, detail="This contact already exists with that type"
        )

    spoc = Spoc(
        name=payload.name,
        email=email,
        spoc_type_id=payload.spoc_type_id,
        lob_id=payload.lob_id,
        oem_id=payload.oem_id,
    )
    db.add(spoc)
    db.commit()
    db.refresh(spoc)
    return _load_out(db, spoc)


@router.patch("/spocs/{spoc_id}", response_model=SpocOut)
def update_spoc(
    spoc_id: uuid.UUID, payload: SpocUpdate, db: Session = Depends(get_db)
) -> SpocOut:
    spoc = db.get(Spoc, spoc_id)
    if spoc is None:
        raise HTTPException(status_code=404, detail="Contact not found")

    updates = payload.model_dump(exclude_unset=True)
    if "email" in updates and updates["email"] is not None:
        updates["email"] = updates["email"].lower()
    if "spoc_type_id" in updates and updates["spoc_type_id"] is not None:
        new_type = db.get(SpocType, updates["spoc_type_id"])
        if new_type is None:
            raise HTTPException(status_code=404, detail="SPOC type not found")
        side = SCOPE_LOB if spoc.lob_id is not None else SCOPE_OEM
        if new_type.scope != side:
            raise HTTPException(
                status_code=400,
                detail=f"SPOC type '{new_type.label}' has scope '{new_type.scope}' "
                f"and cannot be attached to a {side}",
            )

    for key, value in updates.items():
        setattr(spoc, key, value)

    db.commit()
    db.refresh(spoc)
    return _load_out(db, spoc)


@router.delete("/spocs/{spoc_id}", status_code=204)
def delete_spoc(spoc_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    spoc = db.get(Spoc, spoc_id)
    if spoc is None:
        raise HTTPException(status_code=404, detail="Contact not found")
    db.delete(spoc)
    db.commit()
```

- [ ] **Step 5: Run to verify it passes**

```bash
docker compose exec backend pytest tests/test_spoc_routes.py -v
```

Expected: 11 passed.

- [ ] **Step 6: Verify**

```bash
docker compose exec backend pytest -v
```

Expected: 74 passed.

---

## Task 10: `/api/oems`

**Files:**
- Create: `backend/app/schemas/oems.py`, `backend/app/api/routes/oems.py`
- Modify: `backend/app/main.py`
- Test: `backend/tests/test_oem_routes.py`

**Interfaces:**
- Consumes: `resolve_oem`, `create_oem_with_alias`, `add_alias`, `discover_unmapped_oems`, `UnmappedOem` from Task 7.
- Produces: `OemOut` (with nested `aliases: list[OemAliasOut]` and `spoc_count`), endpoints `GET/POST /api/oems`, `PATCH/DELETE /api/oems/{oem_id}`, `POST /api/oems/{oem_id}/aliases`, `DELETE /api/oems/{oem_id}/aliases/{alias_id}`, `GET /api/oems/unmapped`, `POST /api/oems/map`. Consumed by Tasks 20, 21.

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_oem_routes.py`:

```python
from app.models.inventory_import import InventoryImport, InventoryRecord
from app.models.line_of_business import LineOfBusiness
from app.models.spoc import SCOPE_OEM, Spoc, SpocType


def _seed_inventory_oem(db, lob_name, value):
    lob = LineOfBusiness(name=lob_name)
    db.add(lob)
    db.flush()
    imp = InventoryImport(
        lob_id=lob.id, filename="i.csv", file_format="csv", storage_path="/tmp/i.csv"
    )
    db.add(imp)
    db.flush()
    db.add(InventoryRecord(inventory_import_id=imp.id, host_identifier="h",
                           row={}, mapped_fields={"hardware_make_oem": value}))
    db.flush()
    return lob


def test_create_oem_seeds_its_own_alias(client):
    response = client.post("/api/oems", json={"canonical_name": "Cisco Systems, Inc."})
    assert response.status_code == 201
    body = response.json()
    assert body["source"] == "manual"
    assert [a["normalized_alias"] for a in body["aliases"]] == ["cisco"]
    assert body["spoc_count"] == 0


def test_duplicate_canonical_name_is_rejected(client):
    client.post("/api/oems", json={"canonical_name": "Cisco"})
    assert client.post("/api/oems", json={"canonical_name": "Cisco"}).status_code == 400


def test_a_name_colliding_on_normalization_is_rejected(client):
    client.post("/api/oems", json={"canonical_name": "Cisco"})
    response = client.post("/api/oems", json={"canonical_name": "Cisco Systems Inc"})
    assert response.status_code == 400
    assert "alias" in response.json()["detail"].lower()


def test_add_and_remove_an_alias(client):
    oem = client.post("/api/oems", json={"canonical_name": "Hewlett Packard"}).json()
    added = client.post(f"/api/oems/{oem['id']}/aliases", json={"alias": "HPE"})
    assert added.status_code == 201
    alias_id = [a for a in added.json()["aliases"] if a["alias"] == "HPE"][0]["id"]

    removed = client.delete(f"/api/oems/{oem['id']}/aliases/{alias_id}")
    assert removed.status_code == 200
    assert "HPE" not in [a["alias"] for a in removed.json()["aliases"]]


def test_the_canonical_alias_cannot_be_removed(client):
    oem = client.post("/api/oems", json={"canonical_name": "Cisco"}).json()
    alias_id = oem["aliases"][0]["id"]
    response = client.delete(f"/api/oems/{oem['id']}/aliases/{alias_id}")
    assert response.status_code == 409


def test_delete_is_blocked_while_spocs_are_attached(client, db):
    oem = client.post("/api/oems", json={"canonical_name": "Cisco"}).json()
    spoc_type = SpocType(key="vendor", label="Vendor Support", scope=SCOPE_OEM)
    db.add(spoc_type)
    db.flush()
    db.add(Spoc(name="R", email="r@example.com", spoc_type_id=spoc_type.id,
                oem_id=oem["id"]))
    db.flush()
    assert client.delete(f"/api/oems/{oem['id']}").status_code == 409


def test_delete_works_with_no_spocs(client):
    oem = client.post("/api/oems", json={"canonical_name": "Nokia"}).json()
    assert client.delete(f"/api/oems/{oem['id']}").status_code == 204


def test_unmapped_lists_unregistered_names(client, db):
    _seed_inventory_oem(db, "Banking", "Ericsson AB")
    body = client.get("/api/oems/unmapped").json()
    assert [u["value"] for u in body] == ["Ericsson AB"]
    assert body[0]["occurrences"] == 1
    assert body[0]["lobs"] == ["Banking"]


def test_unmapped_can_be_scoped_to_a_lob(client, db):
    banking = _seed_inventory_oem(db, "Banking", "Ericsson AB")
    _seed_inventory_oem(db, "Telecom", "Nokia")
    body = client.get("/api/oems/unmapped", params={"lob_id": str(banking.id)}).json()
    assert [u["normalized"] for u in body] == ["ericsson"]


def test_map_an_unmapped_value_onto_an_existing_oem(client, db):
    _seed_inventory_oem(db, "Banking", "Ericsson AB")
    oem = client.post("/api/oems", json={"canonical_name": "Ericsson Group"}).json()

    response = client.post(
        "/api/oems/map", json={"value": "Ericsson AB", "oem_id": oem["id"]}
    )
    assert response.status_code == 200
    assert client.get("/api/oems/unmapped").json() == []


def test_promote_an_unmapped_value_to_a_new_oem(client, db):
    _seed_inventory_oem(db, "Banking", "Ciena Corp")
    response = client.post("/api/oems/map", json={"value": "Ciena Corp"})
    assert response.status_code == 200
    assert response.json()["canonical_name"] == "Ciena Corp"
    assert response.json()["source"] == "discovered"
    assert client.get("/api/oems/unmapped").json() == []


def test_map_rejects_a_value_that_is_already_registered(client, db):
    client.post("/api/oems", json={"canonical_name": "Cisco"})
    response = client.post("/api/oems/map", json={"value": "Cisco Systems"})
    assert response.status_code == 400


def test_map_rejects_a_blank_value(client):
    assert client.post("/api/oems/map", json={"value": "   "}).status_code == 422
```

- [ ] **Step 2: Run to verify it fails**

```bash
docker compose exec backend pytest tests/test_oem_routes.py -v
```

Expected: 404s throughout.

- [ ] **Step 3: Write the schemas**

Create `backend/app/schemas/oems.py`:

```python
import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, field_validator


class OemAliasOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    alias: str
    normalized_alias: str
    created_at: datetime


class OemOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    canonical_name: str
    source: str
    is_active: bool
    created_at: datetime
    aliases: list[OemAliasOut] = []
    # How many OEM SPOCs hang off this vendor - the directory shows it so an admin can see
    # at a glance which OEMs would actually receive mail.
    spoc_count: int = 0


class OemCreate(BaseModel):
    canonical_name: str

    @field_validator("canonical_name")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("canonical_name must not be blank")
        return stripped


class OemUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    canonical_name: str | None = None
    is_active: bool | None = None


class OemAliasCreate(BaseModel):
    alias: str

    @field_validator("alias")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("alias must not be blank")
        return stripped


class UnmappedOemOut(BaseModel):
    value: str
    normalized: str
    occurrences: int
    lobs: list[str]


class OemMapRequest(BaseModel):
    """Either route `value` to an existing OEM, or promote it to a new one.

    `oem_id` present means alias it onto that vendor. `oem_id` absent means create a new
    OEM named after the value, marked `discovered` because the data suggested it rather
    than an admin inventing it.
    """

    value: str
    oem_id: uuid.UUID | None = None

    @field_validator("value")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("value must not be blank")
        return stripped
```

- [ ] **Step 4: Write the routes**

Create `backend/app/api/routes/oems.py`:

```python
"""OEM registry routes.

Route order matters: `/oems/unmapped` is declared before `/oems/{oem_id}`, otherwise
FastAPI would try to parse the literal string "unmapped" as a UUID and 422.
"""

import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.oem import SOURCE_DISCOVERED, SOURCE_MANUAL, Oem, OemAlias
from app.models.spoc import Spoc
from app.notifications.oem_registry import (
    add_alias,
    create_oem_with_alias,
    discover_unmapped_oems,
    normalize_oem_name,
    resolve_oem,
)
from app.schemas.oems import (
    OemAliasCreate,
    OemCreate,
    OemMapRequest,
    OemOut,
    OemUpdate,
    UnmappedOemOut,
)

router = APIRouter(prefix="/api/oems", tags=["oems"])


def _to_out(db: Session, oem: Oem) -> OemOut:
    out = OemOut.model_validate(oem)
    out.spoc_count = db.query(Spoc).filter(Spoc.oem_id == oem.id).count()
    return out


@router.get("", response_model=list[OemOut])
def list_oems(include_inactive: bool = False, db: Session = Depends(get_db)) -> list[OemOut]:
    query = db.query(Oem)
    if not include_inactive:
        query = query.filter(Oem.is_active.is_(True))
    return [_to_out(db, oem) for oem in query.order_by(Oem.canonical_name.asc()).all()]


@router.get("/unmapped", response_model=list[UnmappedOemOut])
def list_unmapped_oems(
    lob_id: uuid.UUID | None = None, db: Session = Depends(get_db)
) -> list[UnmappedOemOut]:
    """OEM names present in uploaded data that no alias resolves."""
    return [
        UnmappedOemOut(
            value=row.value,
            normalized=row.normalized,
            occurrences=row.occurrences,
            lobs=row.lobs,
        )
        for row in discover_unmapped_oems(db, lob_id=lob_id)
    ]


@router.post("", response_model=OemOut, status_code=201)
def create_oem(payload: OemCreate, db: Session = Depends(get_db)) -> OemOut:
    if db.query(Oem).filter(Oem.canonical_name == payload.canonical_name).one_or_none():
        raise HTTPException(status_code=400, detail="An OEM with this name already exists")

    existing = resolve_oem(db, payload.canonical_name)
    if existing is not None:
        raise HTTPException(
            status_code=400,
            detail=f"'{payload.canonical_name}' already resolves to "
            f"'{existing.canonical_name}' through an alias",
        )

    oem = create_oem_with_alias(db, payload.canonical_name, source=SOURCE_MANUAL)
    db.commit()
    db.refresh(oem)
    return _to_out(db, oem)


@router.post("/map", response_model=OemOut)
def map_oem_value(payload: OemMapRequest, db: Session = Depends(get_db)) -> OemOut:
    existing = resolve_oem(db, payload.value)
    if existing is not None:
        raise HTTPException(
            status_code=400,
            detail=f"'{payload.value}' already resolves to '{existing.canonical_name}'",
        )

    if payload.oem_id is not None:
        oem = db.get(Oem, payload.oem_id)
        if oem is None:
            raise HTTPException(status_code=404, detail="OEM not found")
        add_alias(db, oem, payload.value)
    else:
        oem = create_oem_with_alias(db, payload.value, source=SOURCE_DISCOVERED)

    db.commit()
    db.refresh(oem)
    return _to_out(db, oem)


@router.patch("/{oem_id}", response_model=OemOut)
def update_oem(
    oem_id: uuid.UUID, payload: OemUpdate, db: Session = Depends(get_db)
) -> OemOut:
    oem = db.get(Oem, oem_id)
    if oem is None:
        raise HTTPException(status_code=404, detail="OEM not found")

    updates = payload.model_dump(exclude_unset=True)
    new_name = updates.get("canonical_name")
    if new_name:
        new_name = new_name.strip()
        if not new_name:
            raise HTTPException(status_code=422, detail="canonical_name must not be blank")
        clash = (
            db.query(Oem)
            .filter(Oem.canonical_name == new_name, Oem.id != oem_id)
            .one_or_none()
        )
        if clash is not None:
            raise HTTPException(status_code=400, detail="An OEM with this name already exists")
        updates["canonical_name"] = new_name

    for key, value in updates.items():
        setattr(oem, key, value)

    db.commit()
    db.refresh(oem)
    return _to_out(db, oem)


@router.delete("/{oem_id}", status_code=204)
def delete_oem(oem_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    oem = db.get(Oem, oem_id)
    if oem is None:
        raise HTTPException(status_code=404, detail="OEM not found")

    attached = db.query(Spoc).filter(Spoc.oem_id == oem_id).count()
    if attached:
        raise HTTPException(
            status_code=409,
            detail=f"{attached} contact(s) are attached to this OEM - remove them first",
        )

    db.delete(oem)
    db.commit()


@router.post("/{oem_id}/aliases", response_model=OemOut, status_code=201)
def create_oem_alias(
    oem_id: uuid.UUID, payload: OemAliasCreate, db: Session = Depends(get_db)
) -> OemOut:
    oem = db.get(Oem, oem_id)
    if oem is None:
        raise HTTPException(status_code=404, detail="OEM not found")

    existing = resolve_oem(db, payload.alias)
    if existing is not None:
        raise HTTPException(
            status_code=400,
            detail=f"'{payload.alias}' already resolves to '{existing.canonical_name}'",
        )

    add_alias(db, oem, payload.alias)
    db.commit()
    db.refresh(oem)
    return _to_out(db, oem)


@router.delete("/{oem_id}/aliases/{alias_id}", response_model=OemOut)
def delete_oem_alias(
    oem_id: uuid.UUID, alias_id: uuid.UUID, db: Session = Depends(get_db)
) -> OemOut:
    """Removing the alias for the OEM's own name would make it unresolvable, so it is
    blocked - rename the OEM instead."""
    oem = db.get(Oem, oem_id)
    if oem is None:
        raise HTTPException(status_code=404, detail="OEM not found")

    alias = db.get(OemAlias, alias_id)
    if alias is None or alias.oem_id != oem_id:
        raise HTTPException(status_code=404, detail="Alias not found on this OEM")
    if alias.normalized_alias == normalize_oem_name(oem.canonical_name):
        raise HTTPException(
            status_code=409,
            detail="This alias matches the OEM's own name and cannot be removed",
        )

    db.delete(alias)
    db.commit()
    db.refresh(oem)
    return _to_out(db, oem)
```

- [ ] **Step 5: Register the router**

In `backend/app/main.py`, add `oems` to the routes import list and:

```python
app.include_router(oems.router)
```

- [ ] **Step 6: Run to verify it passes**

```bash
docker compose exec backend pytest tests/test_oem_routes.py -v
```

Expected: 13 passed. If `test_unmapped_lists_unregistered_names` 422s, the `/unmapped` route was declared after `/{oem_id}` — move it up.

- [ ] **Step 7: Verify against real data**

```bash
docker compose restart backend && sleep 5 && curl -s "http://localhost:8000/api/oems/unmapped" | head -c 800
```

Expected: the OEM names actually present in your uploaded inventory, ranked by occurrence count. This is the queue the admin will work through in Task 20.

- [ ] **Step 8: Verify**

```bash
docker compose exec backend pytest -v
```

Expected: 87 passed.

---

## Task 11: HTML sanitization and the field catalog

Two small pure modules that Task 13 depends on. Sanitization runs at API write time, so stored HTML is safe and nothing has to re-clean it at render time.

**Files:**
- Create: `backend/app/notifications/sanitize.py`, `backend/app/notifications/field_catalog.py`
- Test: `backend/tests/test_sanitize.py`, `backend/tests/test_field_catalog.py`

**Interfaces:**
- Produces:
  - `sanitize_html(raw: str | None) -> str`
  - `FieldCategory` dataclass with `key`, `label`, `field_keys: list[str]`
  - `RISK_FIELD_LABELS: dict[str, str]`
  - `build_field_catalog(db: Session) -> list[FieldCategory]`
  - `resolve_field_labels(db: Session, field_keys: list[str]) -> dict[str, str]`
  - `known_field_keys(db: Session) -> set[str]`

  Consumed by Task 13 (validation), Task 15 (`render_digest`), Task 22 (the category picker).

- [ ] **Step 1: Write the sanitizer test**

Create `backend/tests/test_sanitize.py`:

```python
from app.notifications.sanitize import sanitize_html


def test_plain_formatting_survives():
    assert sanitize_html("<p>Hello <b>team</b></p>") == "<p>Hello <b>team</b></p>"


def test_lists_survive():
    html = "<ul><li>one</li><li>two</li></ul>"
    assert sanitize_html(html) == html


def test_script_tags_are_removed_with_their_content():
    assert "alert" not in sanitize_html("<p>hi</p><script>alert(1)</script>")


def test_disallowed_tags_are_stripped_but_their_text_is_kept():
    assert sanitize_html("<div>keep me</div>") == "keep me"


def test_style_attributes_are_dropped():
    assert sanitize_html('<p style="color:red">x</p>') == "<p>x</p>"


def test_event_handlers_are_dropped():
    assert "onclick" not in sanitize_html('<p onclick="steal()">x</p>')


def test_http_links_survive_with_their_href():
    out = sanitize_html('<a href="https://example.com" title="t">link</a>')
    assert 'href="https://example.com"' in out
    assert 'title="t"' in out


def test_javascript_hrefs_are_dropped():
    out = sanitize_html('<a href="javascript:alert(1)">click</a>')
    assert "javascript" not in out


def test_mailto_links_survive():
    assert "mailto:a@example.com" in sanitize_html('<a href="mailto:a@example.com">a</a>')


def test_iframes_are_removed():
    assert "iframe" not in sanitize_html('<iframe src="https://evil.test"></iframe>')


def test_none_and_empty_become_empty_string():
    assert sanitize_html(None) == ""
    assert sanitize_html("") == ""
```

- [ ] **Step 2: Run to verify it fails**

```bash
docker compose exec backend pytest tests/test_sanitize.py -v
```

Expected: `ModuleNotFoundError: No module named 'app.notifications.sanitize'`.

- [ ] **Step 3: Write the sanitizer**

Create `backend/app/notifications/sanitize.py`:

```python
"""Allowlist sanitization for the rich-text parts of an email template.

Runs when a template is saved, not when a digest is rendered: stored HTML is therefore
always already safe, and notification_batch.body_html - which the history screen replays
verbatim - needs no further processing.

The allowlist is deliberately small. This is transactional mail, not a web page: layout
comes from the generated table, and the admin only supplies a paragraph of context.
"""

import bleach

ALLOWED_TAGS = frozenset(
    {"p", "b", "i", "u", "strong", "em", "ul", "ol", "li", "a", "br", "span",
     "h1", "h2", "h3", "h4"}
)
ALLOWED_ATTRIBUTES = {"a": ["href", "title"]}
# No "data:" - a data URI href is a redirect vector and nothing legitimate needs one here.
ALLOWED_PROTOCOLS = frozenset({"http", "https", "mailto"})


def sanitize_html(raw: str | None) -> str:
    """Strip everything outside the allowlist, keeping the text of removed tags.

    strip=True rather than escaping: a pasted <div> should quietly lose its wrapper, not
    show the admin a literal "&lt;div&gt;" in their own email.
    """
    if not raw:
        return ""
    return bleach.clean(
        raw,
        tags=set(ALLOWED_TAGS),
        attributes=ALLOWED_ATTRIBUTES,
        protocols=set(ALLOWED_PROTOCOLS),
        strip=True,
        strip_comments=True,
    )
```

- [ ] **Step 4: Run to verify it passes**

```bash
docker compose exec backend pytest tests/test_sanitize.py -v
```

Expected: 11 passed. If `test_script_tags_are_removed_with_their_content` fails with `alert(1)` still present as text, bleach kept the script body — add `"script"` handling by confirming `strip=True` is set; bleach 6 removes script content by default when the tag is not allowed.

- [ ] **Step 5: Write the field catalog test**

Create `backend/tests/test_field_catalog.py`:

```python
from app.models.template import SOURCE_INVENTORY, SOURCE_SCAN, VulnFieldDefinition
from app.notifications.field_catalog import (
    RISK_CATEGORY_KEY,
    build_field_catalog,
    known_field_keys,
    resolve_field_labels,
)


def _seed(db):
    db.add_all(
        [
            VulnFieldDefinition(
                field_key="plugin_name", label="Plugin Name",
                field_type="text", source=SOURCE_SCAN, sort_order=0,
            ),
            VulnFieldDefinition(
                field_key="node_type", label="Node Type/NE Type",
                field_type="text", source=SOURCE_INVENTORY, sort_order=1,
            ),
        ]
    )
    db.flush()


def test_catalog_has_the_four_categories(db):
    _seed(db)
    categories = build_field_catalog(db)
    assert [c.key for c in categories] == ["scan", "inventory", "workflow", RISK_CATEGORY_KEY]


def test_template_fields_land_in_their_source_category(db):
    _seed(db)
    by_key = {c.key: c for c in build_field_catalog(db)}
    assert "plugin_name" in by_key["scan"].field_keys
    assert "node_type" in by_key["inventory"].field_keys


def test_the_risk_category_is_a_fixed_list(db):
    _seed(db)
    risk = [c for c in build_field_catalog(db) if c.key == RISK_CATEGORY_KEY][0]
    assert "max_severity" in risk.field_keys
    assert "is_kev" in risk.field_keys
    # These are vulnerability_group columns, not template rows, so they must appear even
    # though nothing was seeded for them.
    assert risk.field_keys


def test_labels_come_from_the_template_for_template_fields(db):
    _seed(db)
    labels = resolve_field_labels(db, ["plugin_name", "node_type"])
    assert labels["plugin_name"] == "Plugin Name"
    assert labels["node_type"] == "Node Type/NE Type"


def test_labels_for_risk_fields_are_built_in(db):
    labels = resolve_field_labels(db, ["max_severity", "is_kev"])
    assert labels["max_severity"] == "Severity"
    assert labels["is_kev"] == "KEV"


def test_an_unknown_key_falls_back_to_a_readable_label(db):
    assert resolve_field_labels(db, ["some_custom_thing"]) == {
        "some_custom_thing": "Some Custom Thing"
    }


def test_known_field_keys_covers_template_and_risk(db):
    _seed(db)
    keys = known_field_keys(db)
    assert "plugin_name" in keys
    assert "max_severity" in keys
```

- [ ] **Step 6: Write the field catalog**

Create `backend/app/notifications/field_catalog.py`:

```python
"""Which columns a digest can carry, grouped into the categories the compose screen ticks.

Three categories are exactly the vuln_field_definition.source values that hold visible
fields, so no new taxonomy exists for them. `legacy` is not offered as a category - legacy
fields stay individually selectable under Inventory - because presenting "Legacy" as a
first-class choice would invite admins to mail fields nobody maintains.

The fourth, Risk & Exploit, is a fixed list: these are columns on vulnerability_group
itself rather than rows in vuln_field_definition, so their labels have to live here.
"""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.template import SOURCE_INVENTORY, SOURCE_LEGACY, SOURCE_SCAN, SOURCE_WORKFLOW
from app.models.template import VulnFieldDefinition

RISK_CATEGORY_KEY = "risk"

# Built-in vulnerability_group columns, and the header each one gets in the emailed table.
RISK_FIELD_LABELS: dict[str, str] = {
    "max_severity": "Severity",
    "max_cvss_v3": "CVSS v3",
    "epss_score": "EPSS",
    "is_kev": "KEV",
    "priority_bucket": "Priority",
    "risk_score": "Risk score",
    "cve_list": "CVEs",
    "exploit_sources": "Exploit sources",
}

_TEMPLATE_CATEGORIES: list[tuple[str, str, tuple[str, ...]]] = [
    ("scan", "Scan fields", (SOURCE_SCAN,)),
    ("inventory", "Inventory fields", (SOURCE_INVENTORY, SOURCE_LEGACY)),
    ("workflow", "Workflow fields", (SOURCE_WORKFLOW,)),
]


@dataclass
class FieldCategory:
    key: str
    label: str
    field_keys: list[str]


def build_field_catalog(db: Session) -> list[FieldCategory]:
    rows = db.execute(
        select(VulnFieldDefinition.field_key, VulnFieldDefinition.source).order_by(
            VulnFieldDefinition.sort_order.asc(), VulnFieldDefinition.field_key.asc()
        )
    ).all()

    categories = [
        FieldCategory(
            key=key,
            label=label,
            field_keys=[fk for fk, source in rows if source in sources],
        )
        for key, label, sources in _TEMPLATE_CATEGORIES
    ]
    categories.append(
        FieldCategory(
            key=RISK_CATEGORY_KEY,
            label="Risk & exploit",
            field_keys=list(RISK_FIELD_LABELS),
        )
    )
    return categories


def known_field_keys(db: Session) -> set[str]:
    """Every key a template may legally reference."""
    template_keys = set(db.scalars(select(VulnFieldDefinition.field_key)).all())
    return template_keys | set(RISK_FIELD_LABELS)


def resolve_field_labels(db: Session, field_keys: list[str]) -> dict[str, str]:
    """Column header for each key: the template's label, the built-in risk label, or a
    title-cased fallback so an orphaned key still renders something readable."""
    template_labels = dict(
        db.execute(
            select(VulnFieldDefinition.field_key, VulnFieldDefinition.label).where(
                VulnFieldDefinition.field_key.in_(field_keys)
            )
        ).all()
    )
    return {
        key: template_labels.get(key)
        or RISK_FIELD_LABELS.get(key)
        or key.replace("_", " ").title()
        for key in field_keys
    }
```

- [ ] **Step 7: Run to verify it passes**

```bash
docker compose exec backend pytest tests/test_field_catalog.py tests/test_sanitize.py -v
```

Expected: 18 passed.

- [ ] **Step 8: Verify**

```bash
docker compose exec backend pytest -v
```

Expected: 105 passed.

---

## Task 12: Notification models + migration 0013

Drops `notification_log`. Back up first.

**Files:**
- Create: `backend/app/models/notification.py`, `backend/alembic/versions/0013_notification_center.py`
- Delete: `backend/app/models/notification_log.py`
- Modify: `backend/app/models/__init__.py`, `backend/app/api/routes/vulnerability_groups.py` (remove `/notify`), `backend/app/schemas/vulnerability_groups.py`
- Test: `backend/tests/test_notification_models.py`

**Interfaces:**
- Produces: `EmailTemplate`, `NotificationBatch`, `NotificationBatchItem`; constants `MODE_LOB = "lob"`, `MODE_OEM = "oem"`, `NOTIFICATION_MODES`, `BATCH_SENT = "sent"`, `BATCH_FAILED = "failed"`. Consumed by Tasks 13-17.

- [ ] **Step 1: Back up**

```bash
docker compose exec db pg_dump -U vuln -d vuln_platform -F c -f /tmp/pre-0013.dump
```

```bash
docker compose cp db:/tmp/pre-0013.dump ./data/backups/pre-0013.dump && ls -la ./data/backups/pre-0013.dump
```

```bash
docker compose exec db psql -U vuln -d vuln_platform -c "SELECT count(*) FROM notification_log"
```

Note the count. Those rows are single-vulnerability plaintext sends with no batch equivalent and are discarded by design — if that count is not zero and the history matters to you, export it before Step 5:

```bash
docker compose exec db psql -U vuln -d vuln_platform -c "\copy (SELECT * FROM notification_log) TO '/tmp/notification_log.csv' CSV HEADER" && docker compose cp db:/tmp/notification_log.csv ./data/backups/notification_log.csv
```

- [ ] **Step 2: Write the failing test**

Create `backend/tests/test_notification_models.py`:

```python
import pytest
from sqlalchemy.exc import IntegrityError

from app.models.notification import (
    BATCH_SENT,
    MODE_LOB,
    MODE_OEM,
    EmailTemplate,
    NotificationBatch,
    NotificationBatchItem,
)
from app.models.vulnerability_group import VulnerabilityGroup


@pytest.fixture()
def template(db):
    row = EmailTemplate(
        name="Monthly LOB digest",
        mode=MODE_LOB,
        subject_template="[{{lob}}] {{count}} open vulnerabilities",
        intro_html="<p>Hello</p>",
        field_keys=["plugin_name", "max_severity"],
        field_categories=["scan", "risk"],
    )
    db.add(row)
    db.flush()
    return row


def test_template_defaults(db, template):
    assert template.is_default is False
    assert template.outro_html == ""
    assert template.to_spoc_type_ids == []


def test_template_name_is_unique(db, template):
    db.add(EmailTemplate(name="Monthly LOB digest", mode=MODE_OEM,
                         subject_template="x"))
    with pytest.raises(IntegrityError):
        db.flush()


def test_batch_records_what_was_sent(db, template):
    batch = NotificationBatch(
        mode=MODE_LOB,
        template_id=template.id,
        subject="[Banking] 3 open vulnerabilities",
        to_addresses=["asha@example.com"],
        cc_addresses=["ravi@example.com"],
        body_html="<p>Hello</p>",
        vulnerability_count=3,
        status=BATCH_SENT,
    )
    db.add(batch)
    db.flush()
    assert batch.sent_at is not None
    assert batch.error_message is None


def test_batch_items_cascade_on_batch_delete(db, template):
    group = VulnerabilityGroup(
        dedup_key="dk", group_key="dk::Banking", node_type="router",
        vulnerability_name="v", lob="Banking", max_severity="high",
    )
    batch = NotificationBatch(
        mode=MODE_LOB, subject="s", to_addresses=["a@example.com"],
        body_html="<p>x</p>", vulnerability_count=1, status=BATCH_SENT,
    )
    db.add_all([group, batch])
    db.flush()
    db.add(NotificationBatchItem(batch_id=batch.id, vulnerability_group_id=group.id))
    db.flush()

    db.delete(batch)
    db.flush()
    assert db.query(NotificationBatchItem).count() == 0


def test_a_vulnerability_appears_at_most_once_per_batch(db, template):
    group = VulnerabilityGroup(
        dedup_key="dk", group_key="dk::Banking", node_type="router",
        vulnerability_name="v", lob="Banking", max_severity="high",
    )
    batch = NotificationBatch(
        mode=MODE_LOB, subject="s", to_addresses=["a@example.com"],
        body_html="<p>x</p>", vulnerability_count=1, status=BATCH_SENT,
    )
    db.add_all([group, batch])
    db.flush()
    db.add(NotificationBatchItem(batch_id=batch.id, vulnerability_group_id=group.id))
    db.flush()
    db.add(NotificationBatchItem(batch_id=batch.id, vulnerability_group_id=group.id))
    with pytest.raises(IntegrityError):
        db.flush()


def test_the_old_notification_log_model_is_gone():
    with pytest.raises(ImportError):
        from app.models.notification_log import NotificationLog  # noqa: F401
```

- [ ] **Step 3: Write the models**

Create `backend/app/models/notification.py`:

```python
import uuid
from datetime import datetime

from sqlalchemy import (
    ARRAY,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

# Which direction a digest runs. LOB mode mails one line of business its vulnerabilities;
# OEM mode mails one vendor everything attributed to it, across every LOB.
MODE_LOB = "lob"
MODE_OEM = "oem"
NOTIFICATION_MODES: tuple[str, ...] = (MODE_LOB, MODE_OEM)

# One SMTP message per batch, so there is no partial state to represent.
BATCH_SENT = "sent"
BATCH_FAILED = "failed"


class EmailTemplate(Base):
    """A reusable digest: what it says, which columns it carries, and who it goes to.

    Recipients are expressed as SPOC *type* IDs rather than addresses, so changing who is
    mailed is a directory edit. intro_html/outro_html are sanitized on write - see
    app/notifications/sanitize.py - and are never re-cleaned at render time.

    field_categories is UI state (which boxes were ticked); field_keys is the resolved
    column list and is the only thing the renderer reads.
    """

    __tablename__ = "email_template"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    mode: Mapped[str] = mapped_column(String(8), index=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)

    subject_template: Mapped[str] = mapped_column(String(512))
    intro_html: Mapped[str] = mapped_column(Text, default="")
    outro_html: Mapped[str] = mapped_column(Text, default="")

    field_categories: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    field_keys: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)

    to_spoc_type_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID(as_uuid=True)), default=list
    )
    cc_spoc_type_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(UUID(as_uuid=True)), default=list
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class NotificationBatch(Base):
    """One digest that was actually sent, stored as it went out.

    body_html and subject are the rendered output, not a reference to the template: history
    has to stay truthful after a template is edited or deleted, which is also why
    template_id is ON DELETE SET NULL rather than a hard reference.
    """

    __tablename__ = "notification_batch"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    mode: Mapped[str] = mapped_column(String(8), index=True)
    lob_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("line_of_business.id"), nullable=True, index=True
    )
    oem_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("oem.id"), nullable=True, index=True
    )
    template_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("email_template.id", ondelete="SET NULL"),
        nullable=True,
    )

    subject: Mapped[str] = mapped_column(String(512))
    to_addresses: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    cc_addresses: Mapped[list[str]] = mapped_column(ARRAY(String), default=list)
    body_html: Mapped[str] = mapped_column(Text, default="")

    vulnerability_count: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(16), default=BATCH_SENT, index=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    sent_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )

    items: Mapped[list["NotificationBatchItem"]] = relationship(
        back_populates="batch", cascade="all, delete-orphan"
    )


class NotificationBatchItem(Base):
    """One unique vulnerability included in a batch.

    Read the other way round, this answers "has anyone been told about this vulnerability,
    and when" - which is the question the retired per-group notification_log used to
    half-answer.
    """

    __tablename__ = "notification_batch_item"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    batch_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("notification_batch.id", ondelete="CASCADE"),
        index=True,
    )
    vulnerability_group_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vulnerability_group.id"), index=True
    )

    batch: Mapped["NotificationBatch"] = relationship(back_populates="items")

    __table_args__ = (
        UniqueConstraint("batch_id", "vulnerability_group_id", name="uq_batch_item"),
    )
```

- [ ] **Step 4: Remove the old model and endpoint**

```bash
rm backend/app/models/notification_log.py
```

In `backend/app/models/__init__.py`: delete the `NotificationLog` import and its `__all__` entry; add

```python
from app.models.notification import EmailTemplate, NotificationBatch, NotificationBatchItem
```

with `"EmailTemplate"`, `"NotificationBatch"`, `"NotificationBatchItem"` in `__all__`.

In `backend/app/api/routes/vulnerability_groups.py`: delete the entire `notify_owner` function (lines 213-247) and the now-unused imports of `NotificationLog`, `send_notification_email`, `EmailSendError`, and `NotificationLogOut`.

In `backend/app/schemas/vulnerability_groups.py`: delete `NotificationLogOut` if it is defined there. Confirm nothing else references it:

```bash
docker compose exec backend grep -rn "NotificationLog\|notify_owner\|send_notification_email" app/
```

Expected after the edits: only `app/notifications/email_sender.py` still defines `send_notification_email`. Leave that function in place — Task 16 adds its HTML sibling alongside it.

- [ ] **Step 5: Write the migration**

Create `backend/alembic/versions/0013_notification_center.py`:

```python
"""Notification Center: email_template, notification_batch, notification_batch_item

Drops notification_log. That table recorded single-vulnerability plaintext sends against a
per-group /notify endpoint which this feature replaces with digests; its rows have no batch
equivalent and are not migrated. Export them first if the history matters - see the plan.

Revision ID: 0013
Revises: 0012
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "email_template",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("mode", sa.String(8), nullable=False),
        sa.Column("is_default", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("subject_template", sa.String(512), nullable=False),
        sa.Column("intro_html", sa.Text(), nullable=False, server_default=""),
        sa.Column("outro_html", sa.Text(), nullable=False, server_default=""),
        sa.Column("field_categories", postgresql.ARRAY(sa.String()), server_default="{}"),
        sa.Column("field_keys", postgresql.ARRAY(sa.String()), server_default="{}"),
        sa.Column(
            "to_spoc_type_ids",
            postgresql.ARRAY(postgresql.UUID(as_uuid=True)),
            server_default="{}",
        ),
        sa.Column(
            "cc_spoc_type_ids",
            postgresql.ARRAY(postgresql.UUID(as_uuid=True)),
            server_default="{}",
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_email_template_name", "email_template", ["name"], unique=True)
    op.create_index("ix_email_template_mode", "email_template", ["mode"])

    op.create_table(
        "notification_batch",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("mode", sa.String(8), nullable=False),
        sa.Column(
            "lob_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("line_of_business.id"),
            nullable=True,
        ),
        sa.Column(
            "oem_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("oem.id"), nullable=True
        ),
        sa.Column(
            "template_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("email_template.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("subject", sa.String(512), nullable=False),
        sa.Column("to_addresses", postgresql.ARRAY(sa.String()), server_default="{}"),
        sa.Column("cc_addresses", postgresql.ARRAY(sa.String()), server_default="{}"),
        sa.Column("body_html", sa.Text(), nullable=False, server_default=""),
        sa.Column("vulnerability_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("status", sa.String(16), nullable=False, server_default="sent"),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("sent_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_notification_batch_mode", "notification_batch", ["mode"])
    op.create_index("ix_notification_batch_lob_id", "notification_batch", ["lob_id"])
    op.create_index("ix_notification_batch_oem_id", "notification_batch", ["oem_id"])
    op.create_index("ix_notification_batch_status", "notification_batch", ["status"])

    op.create_table(
        "notification_batch_item",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "batch_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("notification_batch.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "vulnerability_group_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("vulnerability_group.id"),
            nullable=False,
        ),
        sa.UniqueConstraint("batch_id", "vulnerability_group_id", name="uq_batch_item"),
    )
    op.create_index(
        "ix_notification_batch_item_batch_id", "notification_batch_item", ["batch_id"]
    )
    op.create_index(
        "ix_notification_batch_item_group_id",
        "notification_batch_item",
        ["vulnerability_group_id"],
    )

    op.drop_table("notification_log")


def downgrade() -> None:
    op.create_table(
        "notification_log",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "vulnerability_group_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("vulnerability_group.id"),
            nullable=False,
        ),
        sa.Column("recipient", sa.String(255), nullable=False),
        sa.Column("subject", sa.String(512), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="sent"),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("sent_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.drop_table("notification_batch_item")
    op.drop_table("notification_batch")
    op.drop_table("email_template")
```

- [ ] **Step 6: Run the tests**

```bash
docker compose exec db psql -U vuln -d postgres -c "DROP DATABASE IF EXISTS vuln_platform_test"
```

```bash
docker compose restart backend && sleep 5 && docker compose exec backend pytest tests/test_notification_models.py -v
```

Expected: 6 passed.

- [ ] **Step 7: Run the migration**

```bash
docker compose exec backend alembic upgrade head
```

```bash
docker compose exec db psql -U vuln -d vuln_platform -c "\dt" | grep -E "notification|email_template"
```

Expected: `email_template`, `notification_batch`, `notification_batch_item`, and no `notification_log`.

- [ ] **Step 8: Verify**

```bash
docker compose exec backend pytest -v
```

Expected: 111 passed. Confirm the removed endpoint is gone:

```bash
curl -s -o /dev/null -w "%{http_code}\n" -X POST "http://localhost:8000/api/vulnerabilities/00000000-0000-0000-0000-000000000000/notify"
```

Expected: `405` or `404`.

---

## Task 13: `/api/email-templates`

**Files:**
- Create: `backend/app/schemas/notifications.py`, `backend/app/api/routes/notifications.py`
- Modify: `backend/app/main.py`
- Test: `backend/tests/test_email_template_routes.py`

**Interfaces:**
- Consumes: `sanitize_html`, `build_field_catalog`, `known_field_keys` (Task 11); `EmailTemplate`, `NOTIFICATION_MODES` (Task 12).
- Produces: `EmailTemplateOut/Create/Update`, `FieldCategoryOut`; endpoints `GET /api/notifications/field-catalog`, `GET/POST /api/email-templates`, `GET/PATCH/DELETE /api/email-templates/{id}`. Task 17 appends the send endpoints to the same route module.

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_email_template_routes.py`:

```python
import pytest

from app.models.notification import MODE_LOB, MODE_OEM
from app.models.spoc import SCOPE_LOB, SpocType
from app.models.template import SOURCE_SCAN, VulnFieldDefinition


@pytest.fixture()
def seeded(db):
    db.add(
        VulnFieldDefinition(
            field_key="plugin_name", label="Plugin Name",
            field_type="text", source=SOURCE_SCAN, sort_order=0,
        )
    )
    spoc_type = SpocType(key="primary", label="Primary", scope=SCOPE_LOB)
    db.add(spoc_type)
    db.flush()
    return {"spoc_type": spoc_type}


def _payload(**overrides):
    base = {
        "name": "Monthly LOB digest",
        "mode": MODE_LOB,
        "subject_template": "[{{lob}}] {{count}} vulnerabilities",
        "intro_html": "<p>Hello</p>",
        "outro_html": "",
        "field_categories": ["scan"],
        "field_keys": ["plugin_name", "max_severity"],
        "to_spoc_type_ids": [],
        "cc_spoc_type_ids": [],
    }
    base.update(overrides)
    return base


def test_field_catalog_lists_the_categories(client, seeded):
    body = client.get("/api/notifications/field-catalog").json()
    assert [c["key"] for c in body] == ["scan", "inventory", "workflow", "risk"]
    scan = [c for c in body if c["key"] == "scan"][0]
    assert "plugin_name" in scan["field_keys"]
    assert scan["labels"]["plugin_name"] == "Plugin Name"


def test_create_a_template(client, seeded):
    response = client.post("/api/email-templates", json=_payload())
    assert response.status_code == 201
    assert response.json()["is_default"] is False


def test_intro_html_is_sanitized_on_write(client, seeded):
    body = client.post(
        "/api/email-templates",
        json=_payload(intro_html="<p>hi</p><script>alert(1)</script>"),
    ).json()
    assert "script" not in body["intro_html"]
    assert "alert" not in body["intro_html"]


def test_an_unknown_field_key_is_rejected(client, seeded):
    response = client.post(
        "/api/email-templates", json=_payload(field_keys=["plugin_name", "not_a_field"])
    )
    assert response.status_code == 400
    assert "not_a_field" in response.json()["detail"]


def test_empty_field_keys_is_rejected(client, seeded):
    assert client.post("/api/email-templates", json=_payload(field_keys=[])).status_code == 422


def test_an_unknown_mode_is_rejected(client, seeded):
    assert client.post("/api/email-templates", json=_payload(mode="team")).status_code == 422


def test_a_spoc_type_from_the_wrong_scope_is_rejected(client, db, seeded):
    oem_type = SpocType(key="vendor", label="Vendor Support", scope="oem")
    db.add(oem_type)
    db.flush()
    response = client.post(
        "/api/email-templates",
        json=_payload(mode=MODE_LOB, to_spoc_type_ids=[str(oem_type.id)]),
    )
    assert response.status_code == 400


def test_duplicate_name_is_rejected(client, seeded):
    client.post("/api/email-templates", json=_payload())
    assert client.post("/api/email-templates", json=_payload()).status_code == 400


def test_setting_a_default_clears_the_previous_one_in_that_mode(client, seeded):
    first = client.post(
        "/api/email-templates", json=_payload(name="A", is_default=True)
    ).json()
    second = client.post(
        "/api/email-templates", json=_payload(name="B", is_default=True)
    ).json()
    assert second["is_default"] is True
    refreshed = client.get(f"/api/email-templates/{first['id']}").json()
    assert refreshed["is_default"] is False


def test_defaults_are_per_mode(client, seeded):
    lob = client.post(
        "/api/email-templates", json=_payload(name="L", mode=MODE_LOB, is_default=True)
    ).json()
    client.post(
        "/api/email-templates", json=_payload(name="O", mode=MODE_OEM, is_default=True)
    )
    assert client.get(f"/api/email-templates/{lob['id']}").json()["is_default"] is True


def test_list_filters_by_mode(client, seeded):
    client.post("/api/email-templates", json=_payload(name="L", mode=MODE_LOB))
    client.post("/api/email-templates", json=_payload(name="O", mode=MODE_OEM))
    body = client.get("/api/email-templates", params={"mode": MODE_OEM}).json()
    assert [t["name"] for t in body] == ["O"]


def test_patch_re_sanitizes(client, seeded):
    created = client.post("/api/email-templates", json=_payload()).json()
    body = client.patch(
        f"/api/email-templates/{created['id']}",
        json={"outro_html": '<a href="javascript:x()">bad</a>'},
    ).json()
    assert "javascript" not in body["outro_html"]


def test_mode_cannot_be_changed(client, seeded):
    created = client.post("/api/email-templates", json=_payload()).json()
    response = client.patch(f"/api/email-templates/{created['id']}", json={"mode": MODE_OEM})
    assert response.status_code == 422


def test_delete(client, seeded):
    created = client.post("/api/email-templates", json=_payload()).json()
    assert client.delete(f"/api/email-templates/{created['id']}").status_code == 204
    assert client.get(f"/api/email-templates/{created['id']}").status_code == 404
```

- [ ] **Step 2: Run to verify it fails**

```bash
docker compose exec backend pytest tests/test_email_template_routes.py -v
```

Expected: 404s throughout.

- [ ] **Step 3: Write the schemas**

Create `backend/app/schemas/notifications.py`:

```python
import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, field_validator

from app.models.notification import NOTIFICATION_MODES


class FieldCategoryOut(BaseModel):
    key: str
    label: str
    field_keys: list[str]
    # field_key -> column header, so the picker shows the same words the email will.
    labels: dict[str, str]


class EmailTemplateOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    mode: str
    is_default: bool
    subject_template: str
    intro_html: str
    outro_html: str
    field_categories: list[str]
    field_keys: list[str]
    to_spoc_type_ids: list[uuid.UUID]
    cc_spoc_type_ids: list[uuid.UUID]
    created_at: datetime
    updated_at: datetime


class EmailTemplateCreate(BaseModel):
    name: str
    mode: str
    subject_template: str
    intro_html: str = ""
    outro_html: str = ""
    field_categories: list[str] = []
    field_keys: list[str]
    to_spoc_type_ids: list[uuid.UUID] = []
    cc_spoc_type_ids: list[uuid.UUID] = []
    is_default: bool = False

    @field_validator("name", "subject_template")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("must not be blank")
        return stripped

    @field_validator("mode")
    @classmethod
    def _known_mode(cls, value: str) -> str:
        if value not in NOTIFICATION_MODES:
            raise ValueError(f"mode must be one of {NOTIFICATION_MODES}")
        return value

    @field_validator("field_keys")
    @classmethod
    def _at_least_one_column(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("field_keys must contain at least one column")
        return value


class EmailTemplateUpdate(BaseModel):
    """`mode` is absent deliberately: it decides which SPOC scope the recipient type IDs
    must come from, so changing it would silently invalidate them."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = None
    subject_template: str | None = None
    intro_html: str | None = None
    outro_html: str | None = None
    field_categories: list[str] | None = None
    field_keys: list[str] | None = None
    to_spoc_type_ids: list[uuid.UUID] | None = None
    cc_spoc_type_ids: list[uuid.UUID] | None = None
    is_default: bool | None = None
```

- [ ] **Step 4: Write the routes**

Create `backend/app/api/routes/notifications.py`:

```python
"""Email templates and, from Task 17, the send endpoints.

One module because they are one screen's worth of concepts: a template only exists to be
sent, and preview/send both read a template.
"""

import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.notification import EmailTemplate
from app.models.spoc import SpocType
from app.notifications.field_catalog import (
    build_field_catalog,
    known_field_keys,
    resolve_field_labels,
)
from app.notifications.sanitize import sanitize_html
from app.schemas.notifications import (
    EmailTemplateCreate,
    EmailTemplateOut,
    EmailTemplateUpdate,
    FieldCategoryOut,
)

router = APIRouter(prefix="/api", tags=["notifications"])


def _validate_field_keys(db: Session, field_keys: list[str]) -> None:
    unknown = [key for key in field_keys if key not in known_field_keys(db)]
    if unknown:
        raise HTTPException(
            status_code=400, detail=f"Unknown field key(s): {', '.join(sorted(unknown))}"
        )


def _validate_spoc_types_exist(db: Session, type_ids: list[uuid.UUID]) -> None:
    if not type_ids:
        return
    found = {
        row.id for row in db.query(SpocType).filter(SpocType.id.in_(type_ids)).all()
    }
    missing = [str(tid) for tid in type_ids if tid not in found]
    if missing:
        raise HTTPException(
            status_code=400, detail=f"Unknown SPOC type(s): {', '.join(missing)}"
        )


def _validate_to_scope(db: Session, type_ids: list[uuid.UUID], expected_scope: str) -> None:
    """The To list must match the mode's own scope - a LOB digest addressed only to
    OEM-scoped types would resolve to nobody, and the admin would find out when the mail
    failed to arrive rather than when they saved the template. The Cc list is deliberately
    unconstrained: LOB mode copies vendors, OEM mode copies lines of business."""
    rows = db.query(SpocType).filter(SpocType.id.in_(type_ids)).all() if type_ids else []
    wrong = [row.label for row in rows if row.scope != expected_scope]
    if wrong:
        raise HTTPException(
            status_code=400,
            detail=f"SPOC type(s) {', '.join(wrong)} are not '{expected_scope}'-scoped "
            f"and cannot be primary recipients for this mode",
        )


def _clear_other_defaults(db: Session, mode: str, keep_id: uuid.UUID | None) -> None:
    query = db.query(EmailTemplate).filter(
        EmailTemplate.mode == mode, EmailTemplate.is_default.is_(True)
    )
    if keep_id is not None:
        query = query.filter(EmailTemplate.id != keep_id)
    for row in query.all():
        row.is_default = False


@router.get("/notifications/field-catalog", response_model=list[FieldCategoryOut])
def get_field_catalog(db: Session = Depends(get_db)) -> list[FieldCategoryOut]:
    return [
        FieldCategoryOut(
            key=category.key,
            label=category.label,
            field_keys=category.field_keys,
            labels=resolve_field_labels(db, category.field_keys),
        )
        for category in build_field_catalog(db)
    ]


@router.get("/email-templates", response_model=list[EmailTemplateOut])
def list_email_templates(
    mode: str | None = None, db: Session = Depends(get_db)
) -> list[EmailTemplateOut]:
    query = db.query(EmailTemplate)
    if mode:
        query = query.filter(EmailTemplate.mode == mode)
    rows = query.order_by(
        EmailTemplate.mode.asc(), EmailTemplate.is_default.desc(), EmailTemplate.name.asc()
    ).all()
    return [EmailTemplateOut.model_validate(row) for row in rows]


@router.get("/email-templates/{template_id}", response_model=EmailTemplateOut)
def get_email_template(
    template_id: uuid.UUID, db: Session = Depends(get_db)
) -> EmailTemplateOut:
    row = db.get(EmailTemplate, template_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Template not found")
    return EmailTemplateOut.model_validate(row)


@router.post("/email-templates", response_model=EmailTemplateOut, status_code=201)
def create_email_template(
    payload: EmailTemplateCreate, db: Session = Depends(get_db)
) -> EmailTemplateOut:
    if db.query(EmailTemplate).filter(EmailTemplate.name == payload.name).one_or_none():
        raise HTTPException(status_code=400, detail="A template with this name already exists")

    _validate_field_keys(db, payload.field_keys)
    _validate_spoc_types_exist(db, payload.to_spoc_type_ids + payload.cc_spoc_type_ids)
    _validate_to_scope(db, payload.to_spoc_type_ids, payload.mode)

    row = EmailTemplate(
        name=payload.name,
        mode=payload.mode,
        is_default=payload.is_default,
        subject_template=payload.subject_template,
        intro_html=sanitize_html(payload.intro_html),
        outro_html=sanitize_html(payload.outro_html),
        field_categories=payload.field_categories,
        field_keys=payload.field_keys,
        to_spoc_type_ids=payload.to_spoc_type_ids,
        cc_spoc_type_ids=payload.cc_spoc_type_ids,
    )
    db.add(row)
    db.flush()
    if row.is_default:
        _clear_other_defaults(db, row.mode, keep_id=row.id)

    db.commit()
    db.refresh(row)
    return EmailTemplateOut.model_validate(row)


@router.patch("/email-templates/{template_id}", response_model=EmailTemplateOut)
def update_email_template(
    template_id: uuid.UUID, payload: EmailTemplateUpdate, db: Session = Depends(get_db)
) -> EmailTemplateOut:
    row = db.get(EmailTemplate, template_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Template not found")

    updates = payload.model_dump(exclude_unset=True)

    if updates.get("name"):
        clash = (
            db.query(EmailTemplate)
            .filter(EmailTemplate.name == updates["name"], EmailTemplate.id != template_id)
            .one_or_none()
        )
        if clash is not None:
            raise HTTPException(status_code=400, detail="A template with this name already exists")

    if "field_keys" in updates and updates["field_keys"] is not None:
        if not updates["field_keys"]:
            raise HTTPException(status_code=422, detail="field_keys must not be empty")
        _validate_field_keys(db, updates["field_keys"])

    if "to_spoc_type_ids" in updates and updates["to_spoc_type_ids"] is not None:
        _validate_spoc_types_exist(db, updates["to_spoc_type_ids"])
        _validate_to_scope(db, updates["to_spoc_type_ids"], row.mode)
    if "cc_spoc_type_ids" in updates and updates["cc_spoc_type_ids"] is not None:
        _validate_spoc_types_exist(db, updates["cc_spoc_type_ids"])

    for key in ("intro_html", "outro_html"):
        if key in updates and updates[key] is not None:
            updates[key] = sanitize_html(updates[key])

    for key, value in updates.items():
        setattr(row, key, value)

    if row.is_default:
        _clear_other_defaults(db, row.mode, keep_id=row.id)

    db.commit()
    db.refresh(row)
    return EmailTemplateOut.model_validate(row)


@router.delete("/email-templates/{template_id}", status_code=204)
def delete_email_template(template_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    """Batches keep their rendered subject/body, so past sends stay readable; their
    template_id is set null by the FK."""
    row = db.get(EmailTemplate, template_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Template not found")
    db.delete(row)
    db.commit()
```

- [ ] **Step 5: Register the router**

In `backend/app/main.py`, add `notifications` to the routes import list and:

```python
app.include_router(notifications.router)
```

- [ ] **Step 6: Run to verify it passes**

```bash
docker compose exec backend pytest tests/test_email_template_routes.py -v
```

Expected: 14 passed.

- [ ] **Step 7: Verify**

```bash
docker compose exec backend pytest -v
```

Expected: 125 passed.

---

## Task 14: `resolve_recipients()`

**Files:**
- Create: `backend/app/notifications/digest.py`
- Test: `backend/tests/test_resolve_recipients.py`

**Interfaces:**
- Consumes: `Spoc`, `SpocType` (Task 6), `resolve_oem` (Task 7), `EmailTemplate`, `MODE_LOB`, `MODE_OEM` (Task 12).
- Produces:
  - `@dataclass Recipients` with `to: list[str]`, `cc: list[str]`
  - `resolve_recipients(db, *, mode: str, target_id: uuid.UUID, template: EmailTemplate, groups: list[VulnerabilityGroup]) -> Recipients`

  Consumed by Tasks 16, 17.

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_resolve_recipients.py`:

```python
import pytest

from app.models.line_of_business import LineOfBusiness
from app.models.notification import MODE_LOB, MODE_OEM, EmailTemplate
from app.models.spoc import SCOPE_LOB, SCOPE_OEM, Spoc, SpocType
from app.models.vulnerability_group import VulnerabilityGroup
from app.notifications.digest import resolve_recipients
from app.notifications.oem_registry import create_oem_with_alias


@pytest.fixture()
def world(db):
    banking = LineOfBusiness(name="Banking")
    telecom = LineOfBusiness(name="Telecom")
    db.add_all([banking, telecom])
    cisco = create_oem_with_alias(db, "Cisco", source="manual")
    primary = SpocType(key="primary", label="Primary", scope=SCOPE_LOB, sort_order=0)
    escalation = SpocType(key="esc", label="Escalation", scope=SCOPE_LOB, sort_order=1)
    vendor = SpocType(key="vendor", label="Vendor Support", scope=SCOPE_OEM)
    db.add_all([primary, escalation, vendor])
    db.flush()

    db.add_all(
        [
            Spoc(name="Asha", email="asha@example.com",
                 spoc_type_id=primary.id, lob_id=banking.id),
            Spoc(name="Dev", email="dev@example.com",
                 spoc_type_id=escalation.id, lob_id=banking.id),
            Spoc(name="Tel", email="tel@example.com",
                 spoc_type_id=primary.id, lob_id=telecom.id),
            Spoc(name="Ravi", email="ravi@example.com",
                 spoc_type_id=vendor.id, oem_id=cisco.id),
        ]
    )
    db.flush()
    return {
        "banking": banking, "telecom": telecom, "cisco": cisco,
        "primary": primary, "escalation": escalation, "vendor": vendor,
    }


def _group(lob="Banking", oem_vendor="Cisco Systems"):
    return VulnerabilityGroup(
        dedup_key="dk", group_key=f"dk::{lob}", node_type="router",
        vulnerability_name="v", lob=lob, max_severity="high", oem_vendor=oem_vendor,
    )


def _template(world, mode, to_types, cc_types):
    return EmailTemplate(
        name="t", mode=mode, subject_template="s", field_keys=["max_severity"],
        to_spoc_type_ids=[t.id for t in to_types],
        cc_spoc_type_ids=[t.id for t in cc_types],
    )


def test_lob_mode_puts_lob_spocs_in_to(db, world):
    template = _template(world, MODE_LOB, [world["primary"]], [])
    result = resolve_recipients(
        db, mode=MODE_LOB, target_id=world["banking"].id,
        template=template, groups=[_group()],
    )
    assert result.to == ["asha@example.com"]
    assert result.cc == []


def test_lob_mode_ccs_the_oems_present_in_the_selected_groups(db, world):
    template = _template(world, MODE_LOB, [world["primary"]], [world["vendor"]])
    result = resolve_recipients(
        db, mode=MODE_LOB, target_id=world["banking"].id,
        template=template, groups=[_group()],
    )
    assert result.to == ["asha@example.com"]
    assert result.cc == ["ravi@example.com"]


def test_lob_mode_ignores_oems_not_in_the_selection(db, world):
    template = _template(world, MODE_LOB, [world["primary"]], [world["vendor"]])
    result = resolve_recipients(
        db, mode=MODE_LOB, target_id=world["banking"].id,
        template=template, groups=[_group(oem_vendor="Nokia")],
    )
    assert result.cc == []


def test_lob_mode_includes_every_to_type(db, world):
    template = _template(world, MODE_LOB, [world["primary"], world["escalation"]], [])
    result = resolve_recipients(
        db, mode=MODE_LOB, target_id=world["banking"].id,
        template=template, groups=[_group()],
    )
    assert sorted(result.to) == ["asha@example.com", "dev@example.com"]


def test_lob_mode_does_not_leak_another_lobs_contacts(db, world):
    template = _template(world, MODE_LOB, [world["primary"]], [])
    result = resolve_recipients(
        db, mode=MODE_LOB, target_id=world["banking"].id,
        template=template, groups=[_group()],
    )
    assert "tel@example.com" not in result.to


def test_oem_mode_puts_oem_spocs_in_to(db, world):
    template = _template(world, MODE_OEM, [world["vendor"]], [])
    result = resolve_recipients(
        db, mode=MODE_OEM, target_id=world["cisco"].id,
        template=template, groups=[_group()],
    )
    assert result.to == ["ravi@example.com"]


def test_oem_mode_ccs_the_lobs_present_in_the_selection(db, world):
    template = _template(world, MODE_OEM, [world["vendor"]], [world["primary"]])
    result = resolve_recipients(
        db, mode=MODE_OEM, target_id=world["cisco"].id,
        template=template, groups=[_group("Banking"), _group("Telecom")],
    )
    assert result.to == ["ravi@example.com"]
    assert sorted(result.cc) == ["asha@example.com", "tel@example.com"]


def test_inactive_contacts_are_excluded(db, world):
    db.query(Spoc).filter(Spoc.email == "asha@example.com").one().is_active = False
    db.flush()
    template = _template(world, MODE_LOB, [world["primary"]], [])
    result = resolve_recipients(
        db, mode=MODE_LOB, target_id=world["banking"].id,
        template=template, groups=[_group()],
    )
    assert result.to == []


def test_an_address_in_both_lists_stays_in_to_only(db, world):
    """The same person can be a LOB contact and a vendor contact. Sending them both a To
    and a Cc copy is a duplicate, and To is the stronger signal."""
    db.add(
        Spoc(name="Asha at Cisco", email="asha@example.com",
             spoc_type_id=world["vendor"].id, oem_id=world["cisco"].id)
    )
    db.flush()
    template = _template(world, MODE_LOB, [world["primary"]], [world["vendor"]])
    result = resolve_recipients(
        db, mode=MODE_LOB, target_id=world["banking"].id,
        template=template, groups=[_group()],
    )
    assert result.to == ["asha@example.com"]
    assert result.cc == ["ravi@example.com"]


def test_duplicate_addresses_within_a_list_collapse(db, world):
    db.add(
        Spoc(name="Asha again", email="ASHA@example.com",
             spoc_type_id=world["escalation"].id, lob_id=world["banking"].id)
    )
    db.flush()
    template = _template(world, MODE_LOB, [world["primary"], world["escalation"]], [])
    result = resolve_recipients(
        db, mode=MODE_LOB, target_id=world["banking"].id,
        template=template, groups=[_group()],
    )
    assert result.to.count("asha@example.com") == 1


def test_a_template_with_no_types_resolves_to_nobody(db, world):
    template = _template(world, MODE_LOB, [], [])
    result = resolve_recipients(
        db, mode=MODE_LOB, target_id=world["banking"].id,
        template=template, groups=[_group()],
    )
    assert result.to == [] and result.cc == []


def test_an_unknown_mode_raises(db, world):
    template = _template(world, MODE_LOB, [world["primary"]], [])
    with pytest.raises(ValueError):
        resolve_recipients(
            db, mode="team", target_id=world["banking"].id,
            template=template, groups=[_group()],
        )
```

- [ ] **Step 2: Run to verify it fails**

```bash
docker compose exec backend pytest tests/test_resolve_recipients.py -v
```

Expected: `ModuleNotFoundError: No module named 'app.notifications.digest'`.

- [ ] **Step 3: Write the implementation**

Create `backend/app/notifications/digest.py`:

```python
"""Building and sending a vulnerability digest.

Three separate functions on purpose - who gets it, what it says, and actually sending it
are independently testable, and only the last one needs SMTP.
"""

import uuid
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.line_of_business import LineOfBusiness
from app.models.notification import MODE_LOB, MODE_OEM, EmailTemplate
from app.models.spoc import Spoc, SpocType
from app.models.vulnerability_group import VulnerabilityGroup
from app.notifications.oem_registry import resolve_oem


@dataclass
class Recipients:
    to: list[str] = field(default_factory=list)
    cc: list[str] = field(default_factory=list)


def _emails_for(
    db: Session,
    *,
    type_ids: list[uuid.UUID],
    lob_ids: list[uuid.UUID] | None = None,
    oem_ids: list[uuid.UUID] | None = None,
) -> list[str]:
    if not type_ids or not (lob_ids or oem_ids):
        return []

    query = select(Spoc.email).where(
        Spoc.spoc_type_id.in_(type_ids), Spoc.is_active.is_(True)
    )
    if lob_ids:
        query = query.where(Spoc.lob_id.in_(lob_ids))
    else:
        query = query.where(Spoc.oem_id.in_(oem_ids))

    return [email.lower() for email in db.scalars(query).all()]


def _dedupe(values: list[str]) -> list[str]:
    """Order-preserving, so the caller's ordering (type sort order) survives."""
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            out.append(value)
    return out


def _oem_ids_in(db: Session, groups: list[VulnerabilityGroup]) -> list[uuid.UUID]:
    """Registry IDs for the OEM names carried by the selected vulnerabilities.

    Names that resolve to nothing are skipped silently - an unmapped OEM has no contacts by
    definition, and the Unmapped OEMs queue is where that gets fixed.
    """
    ids: list[uuid.UUID] = []
    for raw in {group.oem_vendor for group in groups if group.oem_vendor}:
        oem = resolve_oem(db, raw)
        if oem is not None and oem.id not in ids:
            ids.append(oem.id)
    return ids


def _lob_ids_in(db: Session, groups: list[VulnerabilityGroup]) -> list[uuid.UUID]:
    """VulnerabilityGroup.lob is a name, not an FK, so it is mapped back here."""
    names = {group.lob for group in groups if group.lob}
    if not names:
        return []
    return list(
        db.scalars(
            select(LineOfBusiness.id).where(LineOfBusiness.name.in_(names))
        ).all()
    )


def resolve_recipients(
    db: Session,
    *,
    mode: str,
    target_id: uuid.UUID,
    template: EmailTemplate,
    groups: list[VulnerabilityGroup],
) -> Recipients:
    """Who this digest goes to, derived from the template's SPOC-type rules.

    LOB mode addresses the line of business and copies the vendors whose products actually
    appear in the selection. OEM mode inverts it: the vendor is addressed, and the affected
    lines of business are copied. Either way Cc is derived from the selected
    vulnerabilities, never from the whole database, so nobody is copied on a mail that says
    nothing about them.
    """
    if mode == MODE_LOB:
        to = _emails_for(db, type_ids=template.to_spoc_type_ids, lob_ids=[target_id])
        cc = _emails_for(
            db, type_ids=template.cc_spoc_type_ids, oem_ids=_oem_ids_in(db, groups)
        )
    elif mode == MODE_OEM:
        to = _emails_for(db, type_ids=template.to_spoc_type_ids, oem_ids=[target_id])
        cc = _emails_for(
            db, type_ids=template.cc_spoc_type_ids, lob_ids=_lob_ids_in(db, groups)
        )
    else:
        raise ValueError(f"unknown notification mode: {mode!r}")

    to = _dedupe(to)
    to_set = set(to)
    cc = [address for address in _dedupe(cc) if address not in to_set]
    return Recipients(to=to, cc=cc)
```

Order the SPOC query by type sort order so the To list reads Primary-first. Add `.join(SpocType, Spoc.spoc_type_id == SpocType.id).order_by(SpocType.sort_order.asc(), Spoc.name.asc())` to the query in `_emails_for`, selecting only `Spoc.email`.

- [ ] **Step 4: Run to verify it passes**

```bash
docker compose exec backend pytest tests/test_resolve_recipients.py -v
```

Expected: 12 passed.

- [ ] **Step 5: Verify**

```bash
docker compose exec backend pytest -v
```

Expected: 137 passed.

---

## Task 15: `render_digest()`

**Files:**
- Modify: `backend/app/notifications/digest.py`
- Test: `backend/tests/test_render_digest.py`

**Interfaces:**
- Consumes: `resolve_field_labels` (Task 11), `EmailTemplate` (Task 12).
- Produces:
  - `@dataclass DigestContext` with `lob: str | None`, `oem: str | None`, `count: int`
  - `@dataclass RenderedDigest` with `subject: str`, `html: str`, `text: str`
  - `render_digest(db, *, template: EmailTemplate, groups: list[VulnerabilityGroup], context: DigestContext) -> RenderedDigest`
  - `render_tokens(text: str, context: DigestContext, groups) -> str`

  Consumed by Tasks 16, 17.

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_render_digest.py`:

```python
from app.models.notification import MODE_LOB, EmailTemplate
from app.models.template import SOURCE_SCAN, VulnFieldDefinition
from app.models.vulnerability_group import VulnerabilityGroup
from app.notifications.digest import DigestContext, render_digest


def _seed_template_fields(db):
    db.add(
        VulnFieldDefinition(
            field_key="plugin_name", label="Plugin Name",
            field_type="text", source=SOURCE_SCAN, sort_order=0,
        )
    )
    db.flush()


def _group(**overrides):
    base = dict(
        dedup_key="dk", group_key="dk::Banking", node_type="router",
        vulnerability_name="OpenSSL flaw", lob="Banking", max_severity="critical",
        oem_vendor="Cisco", cve_list=["CVE-2024-1", "CVE-2024-2"], is_kev=True,
        custom_fields={"plugin_name": "OpenSSL Detection"},
    )
    base.update(overrides)
    return VulnerabilityGroup(**base)


def _template(**overrides):
    base = dict(
        name="t", mode=MODE_LOB,
        subject_template="[{{lob}}] {{count}} vulnerabilities as of {{date}}",
        intro_html="<p>Hello {{lob}}</p>", outro_html="<p>Thanks</p>",
        field_keys=["vulnerability_name", "max_severity", "cve_list"],
    )
    base.update(overrides)
    return EmailTemplate(**base)


def test_subject_tokens_are_substituted(db):
    result = render_digest(
        db, template=_template(), groups=[_group()],
        context=DigestContext(lob="Banking", oem=None, count=1),
    )
    assert result.subject.startswith("[Banking] 1 vulnerabilities as of ")


def test_intro_tokens_are_substituted(db):
    result = render_digest(
        db, template=_template(), groups=[_group()],
        context=DigestContext(lob="Banking", oem=None, count=1),
    )
    assert "Hello Banking" in result.html


def test_unknown_tokens_render_empty(db):
    result = render_digest(
        db, template=_template(subject_template="x {{nope}} y"), groups=[_group()],
        context=DigestContext(lob="Banking", oem=None, count=1),
    )
    assert result.subject == "x  y"


def test_oem_token_in_lob_mode_joins_the_vendors_present(db):
    result = render_digest(
        db, template=_template(subject_template="{{oem}}"),
        groups=[_group(oem_vendor="Cisco"), _group(oem_vendor="Nokia")],
        context=DigestContext(lob="Banking", oem=None, count=2),
    )
    assert result.subject in ("Cisco, Nokia", "Nokia, Cisco")


def test_severity_summary_token(db):
    result = render_digest(
        db, template=_template(subject_template="{{severity_summary}}"),
        groups=[_group(max_severity="critical"), _group(max_severity="high"),
                _group(max_severity="critical")],
        context=DigestContext(lob="Banking", oem=None, count=3),
    )
    assert "2 critical" in result.subject
    assert "1 high" in result.subject


def test_the_table_carries_one_column_per_field_key_in_order(db):
    result = render_digest(
        db, template=_template(), groups=[_group()],
        context=DigestContext(lob="Banking", oem=None, count=1),
    )
    headers = result.html.split("<thead>")[1].split("</thead>")[0]
    assert headers.index("Vulnerability Name") < headers.index("Severity")
    assert headers.index("Severity") < headers.index("CVEs")


def test_list_values_are_joined(db):
    result = render_digest(
        db, template=_template(), groups=[_group()],
        context=DigestContext(lob="Banking", oem=None, count=1),
    )
    assert "CVE-2024-1, CVE-2024-2" in result.html


def test_custom_fields_are_used_when_the_column_is_not_a_model_attribute(db):
    _seed_template_fields(db)
    result = render_digest(
        db, template=_template(field_keys=["plugin_name"]), groups=[_group()],
        context=DigestContext(lob="Banking", oem=None, count=1),
    )
    assert "Plugin Name" in result.html
    assert "OpenSSL Detection" in result.html


def test_a_missing_value_renders_an_empty_cell_not_an_error(db):
    result = render_digest(
        db, template=_template(field_keys=["software_version"]),
        groups=[_group(software_version=None)],
        context=DigestContext(lob="Banking", oem=None, count=1),
    )
    assert "<td></td>" in result.html


def test_booleans_render_as_yes_no(db):
    result = render_digest(
        db, template=_template(field_keys=["is_kev"]), groups=[_group(is_kev=True)],
        context=DigestContext(lob="Banking", oem=None, count=1),
    )
    assert ">Yes<" in result.html


def test_cell_values_are_html_escaped(db):
    result = render_digest(
        db, template=_template(field_keys=["vulnerability_name"]),
        groups=[_group(vulnerability_name="<script>alert(1)</script>")],
        context=DigestContext(lob="Banking", oem=None, count=1),
    )
    assert "<script>" not in result.html
    assert "&lt;script&gt;" in result.html


def test_a_plaintext_alternative_is_produced(db):
    result = render_digest(
        db, template=_template(), groups=[_group()],
        context=DigestContext(lob="Banking", oem=None, count=1),
    )
    assert "<" not in result.text
    assert "OpenSSL flaw" in result.text
    assert "Hello Banking" in result.text


def test_an_empty_group_list_still_renders(db):
    result = render_digest(
        db, template=_template(), groups=[],
        context=DigestContext(lob="Banking", oem=None, count=0),
    )
    assert "<tbody>" in result.html
```

- [ ] **Step 2: Run to verify it fails**

```bash
docker compose exec backend pytest tests/test_render_digest.py -v
```

Expected: `ImportError: cannot import name 'render_digest'`.

- [ ] **Step 3: Write the implementation**

Append to `backend/app/notifications/digest.py` (merge the new imports into the existing block at the top):

```python
import html
import re
from collections import Counter
from datetime import date

from app.notifications.field_catalog import resolve_field_labels

_TOKEN = re.compile(r"\{\{\s*(\w+)\s*\}\}")

# Inline styles, not a stylesheet: mail clients strip <style> blocks unpredictably, so
# every rule has to ride on the element.
_TABLE_STYLE = "border-collapse:collapse;width:100%;font-family:Arial,sans-serif;font-size:13px"
_TH_STYLE = "text-align:left;padding:6px 10px;border:1px solid #c6c6cd;background:#e1e3e4"
_TD_STYLE = "padding:6px 10px;border:1px solid #c6c6cd;vertical-align:top"

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


@dataclass
class DigestContext:
    lob: str | None = None
    oem: str | None = None
    count: int = 0


@dataclass
class RenderedDigest:
    subject: str
    html: str
    text: str


def _severity_summary(groups: list[VulnerabilityGroup]) -> str:
    counts = Counter((group.max_severity or "").lower() for group in groups)
    ordered = [
        f"{counts[severity]} {severity}"
        for severity in _SEVERITY_ORDER
        if counts.get(severity)
    ]
    return ", ".join(ordered)


def render_tokens(
    text: str, context: DigestContext, groups: list[VulnerabilityGroup]
) -> str:
    """Substitute {{token}} placeholders. Unknown tokens become empty strings rather than
    raising - an admin's typo should not block a send, and an empty gap is visible."""
    oems = context.oem or ", ".join(
        sorted({group.oem_vendor for group in groups if group.oem_vendor})
    )
    values = {
        "lob": context.lob or "",
        "oem": oems,
        "count": str(context.count),
        "date": date.today().isoformat(),
        "severity_summary": _severity_summary(groups),
    }
    return _TOKEN.sub(lambda match: values.get(match.group(1), ""), text)


def _cell_value(group: VulnerabilityGroup, field_key: str) -> str:
    """Model attribute first, then custom_fields, then empty.

    Booleans become Yes/No because a recipient reading "False" in a KEV column has to stop
    and think about what False meant.
    """
    if hasattr(group, field_key):
        value = getattr(group, field_key)
    else:
        value = (group.custom_fields or {}).get(field_key)

    if value is None or value == "":
        return ""
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value)
    return str(value)


def render_digest(
    db: Session,
    *,
    template: EmailTemplate,
    groups: list[VulnerabilityGroup],
    context: DigestContext,
) -> RenderedDigest:
    """Subject, HTML body, and a plaintext alternative.

    intro_html and outro_html were sanitized when the template was saved, so they are
    inserted as-is. Everything derived from vulnerability data is escaped here - a
    vulnerability name is attacker-influenced text.
    """
    labels = resolve_field_labels(db, list(template.field_keys))

    header_cells = "".join(
        f'<th style="{_TH_STYLE}">{html.escape(labels[key])}</th>'
        for key in template.field_keys
    )
    body_rows = "".join(
        "<tr>"
        + "".join(
            f'<td style="{_TD_STYLE}">{html.escape(_cell_value(group, key))}</td>'
            for key in template.field_keys
        )
        + "</tr>"
        for group in groups
    )

    intro = render_tokens(template.intro_html or "", context, groups)
    outro = render_tokens(template.outro_html or "", context, groups)
    subject = render_tokens(template.subject_template, context, groups)

    body_html = (
        f'<div style="font-family:Arial,sans-serif;font-size:14px;color:#191c1d">'
        f"{intro}"
        f'<table style="{_TABLE_STYLE}">'
        f"<thead><tr>{header_cells}</tr></thead>"
        f"<tbody>{body_rows}</tbody>"
        f"</table>"
        f"{outro}"
        f"</div>"
    )

    text_lines = [
        _strip_tags(intro),
        "",
        " | ".join(labels[key] for key in template.field_keys),
        "-" * 60,
    ]
    text_lines += [
        " | ".join(_cell_value(group, key) for key in template.field_keys)
        for group in groups
    ]
    text_lines += ["", _strip_tags(outro)]

    return RenderedDigest(
        subject=subject, html=body_html, text="\n".join(text_lines).strip()
    )


_TAG = re.compile(r"<[^>]+>")


def _strip_tags(value: str) -> str:
    """Plaintext alternative for clients that will not render HTML. Block tags become
    newlines first so paragraphs do not run together."""
    with_breaks = re.sub(r"</(p|div|h[1-6]|li)>", "\n", value)
    return html.unescape(_TAG.sub("", with_breaks)).strip()
```

- [ ] **Step 4: Run to verify it passes**

```bash
docker compose exec backend pytest tests/test_render_digest.py -v
```

Expected: 13 passed. If `test_a_missing_value_renders_an_empty_cell_not_an_error` fails because the cell carries a style attribute, adjust the assertion to `'style="' + _TD_STYLE + '"></td>'` — the point is an empty cell, not the exact markup.

- [ ] **Step 5: Verify**

```bash
docker compose exec backend pytest -v
```

Expected: 150 passed.

---

## Task 16: Sending

**Files:**
- Modify: `backend/app/notifications/email_sender.py`, `backend/app/notifications/digest.py`
- Test: `backend/tests/test_send_digest.py`

**Interfaces:**
- Consumes: everything from Tasks 14 and 15.
- Produces:
  - `send_html_email(*, to: list[str], cc: list[str], subject: str, html: str, text: str) -> None` in `email_sender.py`
  - `send_digest(db, *, mode: str, target_id: uuid.UUID, template: EmailTemplate, groups: list[VulnerabilityGroup], to: list[str], cc: list[str], context: DigestContext) -> NotificationBatch` in `digest.py`

  Consumed by Task 17.

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_send_digest.py`:

```python
import pytest

from app.models.line_of_business import LineOfBusiness
from app.models.notification import (
    BATCH_FAILED,
    BATCH_SENT,
    MODE_LOB,
    EmailTemplate,
    NotificationBatch,
    NotificationBatchItem,
)
from app.models.vulnerability_group import VulnerabilityGroup
from app.notifications import digest as digest_module
from app.notifications.digest import DigestContext, send_digest
from app.notifications.email_sender import EmailSendError


@pytest.fixture()
def world(db):
    lob = LineOfBusiness(name="Banking")
    template = EmailTemplate(
        name="t", mode=MODE_LOB, subject_template="[{{lob}}] {{count}}",
        intro_html="<p>Hi</p>", field_keys=["vulnerability_name", "max_severity"],
    )
    group = VulnerabilityGroup(
        dedup_key="dk", group_key="dk::Banking", node_type="router",
        vulnerability_name="OpenSSL flaw", lob="Banking", max_severity="high",
    )
    db.add_all([lob, template, group])
    db.flush()
    return {"lob": lob, "template": template, "group": group}


@pytest.fixture()
def captured(monkeypatch):
    calls = []
    monkeypatch.setattr(
        digest_module, "send_html_email", lambda **kwargs: calls.append(kwargs)
    )
    return calls


def test_a_successful_send_writes_a_batch(db, world, captured):
    batch = send_digest(
        db, mode=MODE_LOB, target_id=world["lob"].id, template=world["template"],
        groups=[world["group"]], to=["asha@example.com"], cc=["ravi@example.com"],
        context=DigestContext(lob="Banking", oem=None, count=1),
    )
    assert batch.status == BATCH_SENT
    assert batch.subject == "[Banking] 1"
    assert batch.to_addresses == ["asha@example.com"]
    assert batch.cc_addresses == ["ravi@example.com"]
    assert batch.vulnerability_count == 1
    assert batch.error_message is None
    assert "OpenSSL flaw" in batch.body_html


def test_one_message_is_sent_with_both_lists(db, world, captured):
    send_digest(
        db, mode=MODE_LOB, target_id=world["lob"].id, template=world["template"],
        groups=[world["group"]], to=["asha@example.com"], cc=["ravi@example.com"],
        context=DigestContext(lob="Banking", oem=None, count=1),
    )
    assert len(captured) == 1
    assert captured[0]["to"] == ["asha@example.com"]
    assert captured[0]["cc"] == ["ravi@example.com"]
    assert captured[0]["text"]


def test_items_record_which_vulnerabilities_went_out(db, world, captured):
    batch = send_digest(
        db, mode=MODE_LOB, target_id=world["lob"].id, template=world["template"],
        groups=[world["group"]], to=["asha@example.com"], cc=[],
        context=DigestContext(lob="Banking", oem=None, count=1),
    )
    items = db.query(NotificationBatchItem).filter_by(batch_id=batch.id).all()
    assert [i.vulnerability_group_id for i in items] == [world["group"].id]


def test_a_failed_send_is_recorded_not_raised(db, world, monkeypatch):
    def boom(**kwargs):
        raise EmailSendError("SMTP is not configured (smtp_host is empty)")

    monkeypatch.setattr(digest_module, "send_html_email", boom)

    batch = send_digest(
        db, mode=MODE_LOB, target_id=world["lob"].id, template=world["template"],
        groups=[world["group"]], to=["asha@example.com"], cc=[],
        context=DigestContext(lob="Banking", oem=None, count=1),
    )
    assert batch.status == BATCH_FAILED
    assert "smtp_host" in batch.error_message
    # The attempt is still auditable.
    assert db.query(NotificationBatchItem).filter_by(batch_id=batch.id).count() == 1


def test_a_long_error_is_truncated(db, world, monkeypatch):
    monkeypatch.setattr(
        digest_module,
        "send_html_email",
        lambda **kwargs: (_ for _ in ()).throw(EmailSendError("x" * 5000)),
    )
    batch = send_digest(
        db, mode=MODE_LOB, target_id=world["lob"].id, template=world["template"],
        groups=[world["group"]], to=["a@example.com"], cc=[],
        context=DigestContext(lob="Banking", oem=None, count=1),
    )
    assert len(batch.error_message) <= 2000


def test_the_batch_is_queryable_after_commit(db, world, captured):
    batch = send_digest(
        db, mode=MODE_LOB, target_id=world["lob"].id, template=world["template"],
        groups=[world["group"]], to=["a@example.com"], cc=[],
        context=DigestContext(lob="Banking", oem=None, count=1),
    )
    assert db.query(NotificationBatch).filter_by(id=batch.id).one() is batch
```

- [ ] **Step 2: Run to verify it fails**

```bash
docker compose exec backend pytest tests/test_send_digest.py -v
```

Expected: `ImportError: cannot import name 'send_digest'`.

- [ ] **Step 3: Add the HTML sender**

Append to `backend/app/notifications/email_sender.py`:

```python
def send_html_email(
    *, to: list[str], cc: list[str], subject: str, html: str, text: str
) -> None:
    """One multipart message to every address in `to` + `cc`.

    The plaintext part is set first and the HTML added as the alternative, which is the
    order RFC 2046 wants: clients pick the last part they can render.
    """
    if not settings.smtp_host:
        raise EmailSendError("SMTP is not configured (smtp_host is empty)")
    if not to:
        raise EmailSendError("No To recipients")

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = settings.smtp_from_address or settings.smtp_user or "noreply@localhost"
    message["To"] = ", ".join(to)
    if cc:
        message["Cc"] = ", ".join(cc)
    message.set_content(text)
    message.add_alternative(html, subtype="html")

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as client:
            if settings.smtp_use_tls:
                client.starttls()
            if settings.smtp_user:
                client.login(settings.smtp_user, settings.smtp_password)
            client.send_message(message, to_addrs=to + cc)
    except (OSError, smtplib.SMTPException) as exc:
        raise EmailSendError(str(exc)) from exc
```

- [ ] **Step 4: Add `send_digest`**

Append to `backend/app/notifications/digest.py`, adding to the imports:

```python
from app.models.notification import (
    BATCH_FAILED,
    BATCH_SENT,
    NotificationBatch,
    NotificationBatchItem,
)
from app.notifications.email_sender import EmailSendError, send_html_email
```

```python
def send_digest(
    db: Session,
    *,
    mode: str,
    target_id: uuid.UUID,
    template: EmailTemplate,
    groups: list[VulnerabilityGroup],
    to: list[str],
    cc: list[str],
    context: DigestContext,
) -> NotificationBatch:
    """Render, send one message, and record exactly what went out.

    A failed send is recorded rather than raised: the caller wants a batch row either way,
    because "we tried to tell Banking on the 3rd and SMTP was down" is history worth
    keeping. One SMTP message per batch means there is no partial state - the batch is
    wholly sent or wholly failed.
    """
    rendered = render_digest(db, template=template, groups=groups, context=context)

    batch = NotificationBatch(
        mode=mode,
        lob_id=target_id if mode == MODE_LOB else None,
        oem_id=target_id if mode == MODE_OEM else None,
        template_id=template.id,
        subject=rendered.subject,
        to_addresses=to,
        cc_addresses=cc,
        body_html=rendered.html,
        vulnerability_count=len(groups),
        status=BATCH_SENT,
    )

    try:
        send_html_email(
            to=to, cc=cc, subject=rendered.subject, html=rendered.html, text=rendered.text
        )
    except EmailSendError as exc:
        batch.status = BATCH_FAILED
        batch.error_message = str(exc)[:2000]

    db.add(batch)
    db.flush()
    for group in groups:
        db.add(
            NotificationBatchItem(batch_id=batch.id, vulnerability_group_id=group.id)
        )
    db.commit()
    db.refresh(batch)
    return batch
```

Note `send_html_email` is imported into `digest`'s namespace, which is what lets the tests monkeypatch `digest_module.send_html_email`. Do not call it as `email_sender.send_html_email`.

- [ ] **Step 5: Run to verify it passes**

```bash
docker compose exec backend pytest tests/test_send_digest.py -v
```

Expected: 6 passed.

- [ ] **Step 6: Verify**

```bash
docker compose exec backend pytest -v
```

Expected: 156 passed.

---

## Task 17: `/api/notifications` preview, send, and history

**Files:**
- Modify: `backend/app/schemas/notifications.py`, `backend/app/api/routes/notifications.py`
- Test: `backend/tests/test_notification_routes.py`

**Interfaces:**
- Consumes: `resolve_recipients`, `render_digest`, `send_digest`, `DigestContext` (Tasks 14-16).
- Produces: `DigestRequest`, `DigestPreviewOut`, `NotificationBatchOut`, `NotificationBatchDetailOut`, `BatchItemOut`; endpoints `POST /api/notifications/preview`, `POST /api/notifications/send`, `GET /api/notifications/batches`, `GET /api/notifications/batches/{id}`, `GET /api/notifications/candidates`. Consumed by Tasks 18, 23, 24.

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_notification_routes.py`:

```python
import pytest

from app.models.line_of_business import LineOfBusiness
from app.models.notification import MODE_LOB, MODE_OEM, EmailTemplate
from app.models.spoc import SCOPE_LOB, SCOPE_OEM, Spoc, SpocType
from app.models.vulnerability_group import VulnerabilityGroup
from app.notifications import digest as digest_module
from app.notifications.oem_registry import create_oem_with_alias


@pytest.fixture()
def sent(monkeypatch):
    calls = []
    monkeypatch.setattr(
        digest_module, "send_html_email", lambda **kwargs: calls.append(kwargs)
    )
    return calls


@pytest.fixture()
def world(db):
    lob = LineOfBusiness(name="Banking")
    db.add(lob)
    cisco = create_oem_with_alias(db, "Cisco", source="manual")
    lob_type = SpocType(key="primary", label="Primary", scope=SCOPE_LOB)
    oem_type = SpocType(key="vendor", label="Vendor Support", scope=SCOPE_OEM)
    db.add_all([lob_type, oem_type])
    db.flush()
    db.add_all(
        [
            Spoc(name="Asha", email="asha@example.com",
                 spoc_type_id=lob_type.id, lob_id=lob.id),
            Spoc(name="Ravi", email="ravi@example.com",
                 spoc_type_id=oem_type.id, oem_id=cisco.id),
        ]
    )
    template = EmailTemplate(
        name="LOB digest", mode=MODE_LOB, subject_template="[{{lob}}] {{count}}",
        intro_html="<p>Hi</p>", field_keys=["vulnerability_name", "max_severity"],
        to_spoc_type_ids=[lob_type.id], cc_spoc_type_ids=[oem_type.id],
    )
    group = VulnerabilityGroup(
        dedup_key="dk", group_key="dk::Banking", node_type="router",
        vulnerability_name="OpenSSL flaw", lob="Banking", max_severity="high",
        oem_vendor="Cisco",
    )
    db.add_all([template, group])
    db.flush()
    return {"lob": lob, "cisco": cisco, "template": template, "group": group}


def _body(world, **overrides):
    base = {
        "mode": MODE_LOB,
        "target_id": str(world["lob"].id),
        "template_id": str(world["template"].id),
        "group_ids": [str(world["group"].id)],
    }
    base.update(overrides)
    return base


def test_candidates_for_a_lob(client, world):
    body = client.get(
        "/api/notifications/candidates",
        params={"mode": MODE_LOB, "target_id": str(world["lob"].id)},
    ).json()
    assert [v["vulnerability_name"] for v in body] == ["OpenSSL flaw"]


def test_candidates_for_an_oem_span_lobs(client, world, db):
    db.add(
        VulnerabilityGroup(
            dedup_key="dk2", group_key="dk2::Telecom", node_type="switch",
            vulnerability_name="Other flaw", lob="Telecom", max_severity="low",
            oem_vendor="Cisco Systems",
        )
    )
    db.flush()
    body = client.get(
        "/api/notifications/candidates",
        params={"mode": MODE_OEM, "target_id": str(world["cisco"].id)},
    ).json()
    assert sorted(v["vulnerability_name"] for v in body) == ["OpenSSL flaw", "Other flaw"]


def test_preview_resolves_recipients_and_renders(client, world):
    body = client.post("/api/notifications/preview", json=_body(world)).json()
    assert body["to"] == ["asha@example.com"]
    assert body["cc"] == ["ravi@example.com"]
    assert body["subject"] == "[Banking] 1"
    assert "OpenSSL flaw" in body["html"]
    assert body["vulnerability_count"] == 1


def test_preview_does_not_send_or_record(client, world, sent, db):
    from app.models.notification import NotificationBatch

    client.post("/api/notifications/preview", json=_body(world))
    assert sent == []
    assert db.query(NotificationBatch).count() == 0


def test_preview_honours_recipient_overrides(client, world):
    body = client.post(
        "/api/notifications/preview",
        json=_body(world, to_override=["someone@example.com"], cc_override=[]),
    ).json()
    assert body["to"] == ["someone@example.com"]
    assert body["cc"] == []


def test_send_creates_a_batch(client, world, sent):
    response = client.post("/api/notifications/send", json=_body(world))
    assert response.status_code == 201
    body = response.json()
    assert body["status"] == "sent"
    assert body["vulnerability_count"] == 1
    assert len(sent) == 1


def test_send_with_no_groups_is_rejected(client, world, sent):
    response = client.post("/api/notifications/send", json=_body(world, group_ids=[]))
    assert response.status_code == 400
    assert sent == []


def test_send_with_no_resolved_recipients_is_rejected(client, world, sent, db):
    db.query(Spoc).filter(Spoc.email == "asha@example.com").delete()
    db.flush()
    response = client.post("/api/notifications/send", json=_body(world))
    assert response.status_code == 400
    assert "recipient" in response.json()["detail"].lower()
    assert sent == []


def test_send_rejects_a_template_whose_mode_does_not_match(client, world, sent):
    response = client.post("/api/notifications/send", json=_body(world, mode=MODE_OEM))
    assert response.status_code == 400


def test_send_rejects_an_unknown_target(client, world, sent):
    import uuid

    response = client.post(
        "/api/notifications/send", json=_body(world, target_id=str(uuid.uuid4()))
    )
    assert response.status_code == 404


def test_batches_list_and_detail(client, world, sent):
    created = client.post("/api/notifications/send", json=_body(world)).json()

    listed = client.get("/api/notifications/batches").json()
    assert [b["id"] for b in listed] == [created["id"]]
    assert listed[0]["target_name"] == "Banking"

    detail = client.get(f"/api/notifications/batches/{created['id']}").json()
    assert detail["body_html"]
    assert [i["vulnerability_name"] for i in detail["items"]] == ["OpenSSL flaw"]


def test_batches_can_be_filtered_by_mode(client, world, sent):
    client.post("/api/notifications/send", json=_body(world))
    assert client.get(
        "/api/notifications/batches", params={"mode": MODE_OEM}
    ).json() == []
```

- [ ] **Step 2: Run to verify it fails**

```bash
docker compose exec backend pytest tests/test_notification_routes.py -v
```

Expected: 404s throughout.

- [ ] **Step 3: Add the schemas**

Append to `backend/app/schemas/notifications.py`:

```python
class DigestRequest(BaseModel):
    """Shared by preview and send. An override list replaces the resolved list outright -
    partial merging would make it impossible to remove a recipient the rules add."""

    mode: str
    target_id: uuid.UUID
    template_id: uuid.UUID
    group_ids: list[uuid.UUID] = []
    to_override: list[str] | None = None
    cc_override: list[str] | None = None

    @field_validator("mode")
    @classmethod
    def _known_mode(cls, value: str) -> str:
        if value not in NOTIFICATION_MODES:
            raise ValueError(f"mode must be one of {NOTIFICATION_MODES}")
        return value


class DigestPreviewOut(BaseModel):
    to: list[str]
    cc: list[str]
    subject: str
    html: str
    text: str
    vulnerability_count: int


class CandidateOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    vulnerability_name: str
    lob: str
    oem_vendor: str | None
    max_severity: str
    priority_bucket: str | None
    solution_status: str
    host_count: int


class BatchItemOut(BaseModel):
    vulnerability_group_id: uuid.UUID
    vulnerability_name: str
    lob: str
    max_severity: str


class NotificationBatchOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    mode: str
    lob_id: uuid.UUID | None
    oem_id: uuid.UUID | None
    template_id: uuid.UUID | None
    subject: str
    to_addresses: list[str]
    cc_addresses: list[str]
    vulnerability_count: int
    status: str
    error_message: str | None
    sent_at: datetime
    # The LOB or OEM name, resolved for display so history reads without extra lookups.
    target_name: str | None = None


class NotificationBatchDetailOut(NotificationBatchOut):
    body_html: str
    items: list[BatchItemOut] = []
```

- [ ] **Step 4: Add the routes**

Append to `backend/app/api/routes/notifications.py`, extending the imports with the new schemas plus:

```python
from app.models.line_of_business import LineOfBusiness
from app.models.notification import (
    MODE_LOB,
    MODE_OEM,
    NotificationBatch,
    NotificationBatchItem,
)
from app.models.oem import Oem
from app.models.vulnerability_group import VulnerabilityGroup
from app.notifications.digest import (
    DigestContext,
    render_digest,
    resolve_recipients,
    send_digest,
)
from app.notifications.oem_registry import resolve_oem
```

```python
def _load_target(db: Session, mode: str, target_id: uuid.UUID):
    """The LOB or OEM a digest is addressed to, plus its display name."""
    if mode == MODE_LOB:
        lob = db.get(LineOfBusiness, target_id)
        if lob is None:
            raise HTTPException(status_code=404, detail="LOB not found")
        return lob, lob.name
    oem = db.get(Oem, target_id)
    if oem is None:
        raise HTTPException(status_code=404, detail="OEM not found")
    return oem, oem.canonical_name


def _candidate_query(db: Session, mode: str, target_id: uuid.UUID):
    """Which unique vulnerabilities a target could be told about.

    LOB mode is a straight column match. OEM mode has to go through the registry: a group's
    oem_vendor is a raw string, so every alias of the target OEM is matched, which is what
    makes "all Cisco vulnerabilities across every LOB" work despite inconsistent spelling.
    """
    query = db.query(VulnerabilityGroup)
    if mode == MODE_LOB:
        lob = db.get(LineOfBusiness, target_id)
        if lob is None:
            raise HTTPException(status_code=404, detail="LOB not found")
        return query.filter(VulnerabilityGroup.lob == lob.name)

    oem = db.get(Oem, target_id)
    if oem is None:
        raise HTTPException(status_code=404, detail="OEM not found")
    candidates = [
        group
        for group in query.filter(VulnerabilityGroup.oem_vendor.isnot(None)).all()
        if (resolved := resolve_oem(db, group.oem_vendor)) is not None
        and resolved.id == oem.id
    ]
    return candidates


def _candidates(db: Session, mode: str, target_id: uuid.UUID) -> list[VulnerabilityGroup]:
    result = _candidate_query(db, mode, target_id)
    return result if isinstance(result, list) else result.all()


def _prepare(db: Session, payload: DigestRequest):
    template = db.get(EmailTemplate, payload.template_id)
    if template is None:
        raise HTTPException(status_code=404, detail="Template not found")
    if template.mode != payload.mode:
        raise HTTPException(
            status_code=400,
            detail=f"Template '{template.name}' is a {template.mode} template "
            f"and cannot be used in {payload.mode} mode",
        )

    _, target_name = _load_target(db, payload.mode, payload.target_id)

    groups = (
        db.query(VulnerabilityGroup)
        .filter(VulnerabilityGroup.id.in_(payload.group_ids))
        .all()
        if payload.group_ids
        else []
    )

    resolved = resolve_recipients(
        db, mode=payload.mode, target_id=payload.target_id,
        template=template, groups=groups,
    )
    to = payload.to_override if payload.to_override is not None else resolved.to
    cc = payload.cc_override if payload.cc_override is not None else resolved.cc

    context = DigestContext(
        lob=target_name if payload.mode == MODE_LOB else None,
        oem=target_name if payload.mode == MODE_OEM else None,
        count=len(groups),
    )
    return template, groups, to, cc, context


@router.get("/notifications/candidates", response_model=list[CandidateOut])
def list_candidates(
    mode: str, target_id: uuid.UUID, db: Session = Depends(get_db)
) -> list[CandidateOut]:
    if mode not in (MODE_LOB, MODE_OEM):
        raise HTTPException(status_code=422, detail="mode must be 'lob' or 'oem'")
    return [CandidateOut.model_validate(g) for g in _candidates(db, mode, target_id)]


@router.post("/notifications/preview", response_model=DigestPreviewOut)
def preview_digest(payload: DigestRequest, db: Session = Depends(get_db)) -> DigestPreviewOut:
    """Exactly what send would produce, without sending or recording anything."""
    template, groups, to, cc, context = _prepare(db, payload)
    rendered = render_digest(db, template=template, groups=groups, context=context)
    return DigestPreviewOut(
        to=to, cc=cc, subject=rendered.subject, html=rendered.html,
        text=rendered.text, vulnerability_count=len(groups),
    )


@router.post("/notifications/send", response_model=NotificationBatchOut, status_code=201)
def send_notification(
    payload: DigestRequest, db: Session = Depends(get_db)
) -> NotificationBatchOut:
    template, groups, to, cc, context = _prepare(db, payload)

    if not groups:
        raise HTTPException(
            status_code=400, detail="Select at least one vulnerability to send"
        )
    if not to:
        raise HTTPException(
            status_code=400,
            detail="No recipients resolved - add a contact of a To type to this target, "
            "or set recipients manually",
        )

    batch = send_digest(
        db, mode=payload.mode, target_id=payload.target_id, template=template,
        groups=groups, to=to, cc=cc, context=context,
    )
    out = NotificationBatchOut.model_validate(batch)
    out.target_name = context.lob or context.oem
    return out


@router.get("/notifications/batches", response_model=list[NotificationBatchOut])
def list_batches(
    mode: str | None = None,
    lob_id: uuid.UUID | None = None,
    oem_id: uuid.UUID | None = None,
    status: str | None = None,
    db: Session = Depends(get_db),
) -> list[NotificationBatchOut]:
    query = db.query(NotificationBatch)
    if mode:
        query = query.filter(NotificationBatch.mode == mode)
    if lob_id is not None:
        query = query.filter(NotificationBatch.lob_id == lob_id)
    if oem_id is not None:
        query = query.filter(NotificationBatch.oem_id == oem_id)
    if status:
        query = query.filter(NotificationBatch.status == status)

    rows = query.order_by(NotificationBatch.sent_at.desc()).all()
    out: list[NotificationBatchOut] = []
    for batch in rows:
        item = NotificationBatchOut.model_validate(batch)
        item.target_name = _target_name(db, batch)
        out.append(item)
    return out


def _target_name(db: Session, batch: NotificationBatch) -> str | None:
    if batch.lob_id is not None:
        lob = db.get(LineOfBusiness, batch.lob_id)
        return lob.name if lob else None
    if batch.oem_id is not None:
        oem = db.get(Oem, batch.oem_id)
        return oem.canonical_name if oem else None
    return None


@router.get(
    "/notifications/batches/{batch_id}", response_model=NotificationBatchDetailOut
)
def get_batch(
    batch_id: uuid.UUID, db: Session = Depends(get_db)
) -> NotificationBatchDetailOut:
    batch = db.get(NotificationBatch, batch_id)
    if batch is None:
        raise HTTPException(status_code=404, detail="Batch not found")

    rows = (
        db.query(NotificationBatchItem, VulnerabilityGroup)
        .join(
            VulnerabilityGroup,
            NotificationBatchItem.vulnerability_group_id == VulnerabilityGroup.id,
        )
        .filter(NotificationBatchItem.batch_id == batch_id)
        .all()
    )

    detail = NotificationBatchDetailOut.model_validate(batch)
    detail.target_name = _target_name(db, batch)
    detail.items = [
        BatchItemOut(
            vulnerability_group_id=group.id,
            vulnerability_name=group.vulnerability_name,
            lob=group.lob,
            max_severity=group.max_severity,
        )
        for _, group in rows
    ]
    return detail
```

- [ ] **Step 5: Run to verify it passes**

```bash
docker compose exec backend pytest tests/test_notification_routes.py -v
```

Expected: 12 passed.

- [ ] **Step 6: Verify the whole backend**

```bash
docker compose restart backend && sleep 5 && docker compose exec backend pytest -v
```

Expected: 168 passed.

```bash
curl -s http://localhost:8000/openapi.json | python -c "import json,sys; print('\n'.join(sorted(json.load(sys.stdin)['paths'])))"
```

Expected: every path from the spec's API table is listed, and `/api/vulnerability-groups` is absent.

---

## Phase 4 — Frontend

Remaining tasks 18-24 are the React work. They depend only on the endpoints delivered above, so the backend can be exercised with `curl` before any of them start.

## Task 18: Frontend API modules

**Files:**
- Create: `frontend/src/api/spocs.ts`, `frontend/src/api/notifications.ts`
- Modify: `frontend/package.json`

**Interfaces:**
- Consumes: `apiClient` exported from `frontend/src/api/client.ts`.
- Produces: types `SpocType`, `Spoc`, `Oem`, `OemAlias`, `UnmappedOem`, `EmailTemplate`, `FieldCategory`, `DigestRequest`, `DigestPreview`, `NotificationBatch`, `NotificationBatchDetail`, `Candidate`; and one function per endpoint. Consumed by Tasks 19-24.

- [ ] **Step 1: Install the editor dependency**

```bash
cd frontend && npm install @tiptap/react@^2.10.0 @tiptap/starter-kit@^2.10.0 @tiptap/extension-link@^2.10.0
```

- [ ] **Step 2: Write `spocs.ts`**

Create `frontend/src/api/spocs.ts`:

```typescript
import { apiClient } from "./client";

export type SpocScope = "lob" | "oem";

export interface SpocType {
  id: string;
  key: string;
  label: string;
  scope: SpocScope;
  sort_order: number;
  is_system: boolean;
  created_at: string;
}

export interface Spoc {
  id: string;
  name: string;
  email: string;
  spoc_type_id: string;
  lob_id: string | null;
  oem_id: string | null;
  is_active: boolean;
  created_at: string;
  spoc_type_key: string;
  spoc_type_label: string;
  scope: SpocScope;
  lob_name: string | null;
  oem_name: string | null;
}

export interface OemAlias {
  id: string;
  alias: string;
  normalized_alias: string;
  created_at: string;
}

export interface Oem {
  id: string;
  canonical_name: string;
  source: "discovered" | "manual";
  is_active: boolean;
  created_at: string;
  aliases: OemAlias[];
  spoc_count: number;
}

/** An OEM spelling seen in uploaded data that no alias resolves yet. */
export interface UnmappedOem {
  value: string;
  normalized: string;
  occurrences: number;
  lobs: string[];
}

export async function listSpocTypes(scope?: SpocScope): Promise<SpocType[]> {
  const { data } = await apiClient.get<SpocType[]>("/api/spoc-types", {
    params: scope ? { scope } : undefined,
  });
  return data;
}

export async function createSpocType(body: {
  label: string;
  scope: SpocScope;
  sort_order?: number;
}): Promise<SpocType> {
  const { data } = await apiClient.post<SpocType>("/api/spoc-types", body);
  return data;
}

export async function updateSpocType(
  id: string,
  body: { label?: string; sort_order?: number }
): Promise<SpocType> {
  const { data } = await apiClient.patch<SpocType>(`/api/spoc-types/${id}`, body);
  return data;
}

export async function deleteSpocType(id: string): Promise<void> {
  await apiClient.delete(`/api/spoc-types/${id}`);
}

export async function listSpocs(params: {
  lob_id?: string;
  oem_id?: string;
  scope?: SpocScope;
  is_active?: boolean;
} = {}): Promise<Spoc[]> {
  const { data } = await apiClient.get<Spoc[]>("/api/spocs", { params });
  return data;
}

export async function createSpoc(body: {
  name: string;
  email: string;
  spoc_type_id: string;
  lob_id?: string;
  oem_id?: string;
}): Promise<Spoc> {
  const { data } = await apiClient.post<Spoc>("/api/spocs", body);
  return data;
}

export async function updateSpoc(
  id: string,
  body: { name?: string; email?: string; spoc_type_id?: string; is_active?: boolean }
): Promise<Spoc> {
  const { data } = await apiClient.patch<Spoc>(`/api/spocs/${id}`, body);
  return data;
}

export async function deleteSpoc(id: string): Promise<void> {
  await apiClient.delete(`/api/spocs/${id}`);
}

export async function listOems(includeInactive = false): Promise<Oem[]> {
  const { data } = await apiClient.get<Oem[]>("/api/oems", {
    params: { include_inactive: includeInactive },
  });
  return data;
}

export async function createOem(canonicalName: string): Promise<Oem> {
  const { data } = await apiClient.post<Oem>("/api/oems", {
    canonical_name: canonicalName,
  });
  return data;
}

export async function updateOem(
  id: string,
  body: { canonical_name?: string; is_active?: boolean }
): Promise<Oem> {
  const { data } = await apiClient.patch<Oem>(`/api/oems/${id}`, body);
  return data;
}

export async function deleteOem(id: string): Promise<void> {
  await apiClient.delete(`/api/oems/${id}`);
}

export async function addOemAlias(oemId: string, alias: string): Promise<Oem> {
  const { data } = await apiClient.post<Oem>(`/api/oems/${oemId}/aliases`, { alias });
  return data;
}

export async function deleteOemAlias(oemId: string, aliasId: string): Promise<Oem> {
  const { data } = await apiClient.delete<Oem>(`/api/oems/${oemId}/aliases/${aliasId}`);
  return data;
}

export async function listUnmappedOems(lobId?: string): Promise<UnmappedOem[]> {
  const { data } = await apiClient.get<UnmappedOem[]>("/api/oems/unmapped", {
    params: lobId ? { lob_id: lobId } : undefined,
  });
  return data;
}

/** Alias `value` onto `oemId`, or promote it to a new OEM when `oemId` is omitted. */
export async function mapOemValue(value: string, oemId?: string): Promise<Oem> {
  const { data } = await apiClient.post<Oem>("/api/oems/map", { value, oem_id: oemId });
  return data;
}
```

- [ ] **Step 3: Write `notifications.ts`**

Create `frontend/src/api/notifications.ts`:

```typescript
import { apiClient } from "./client";

export type NotificationMode = "lob" | "oem";

export interface FieldCategory {
  key: string;
  label: string;
  field_keys: string[];
  labels: Record<string, string>;
}

export interface EmailTemplate {
  id: string;
  name: string;
  mode: NotificationMode;
  is_default: boolean;
  subject_template: string;
  intro_html: string;
  outro_html: string;
  field_categories: string[];
  field_keys: string[];
  to_spoc_type_ids: string[];
  cc_spoc_type_ids: string[];
  created_at: string;
  updated_at: string;
}

export type EmailTemplateInput = Omit<
  EmailTemplate,
  "id" | "created_at" | "updated_at"
>;

export interface Candidate {
  id: string;
  vulnerability_name: string;
  lob: string;
  oem_vendor: string | null;
  max_severity: string;
  priority_bucket: string | null;
  solution_status: string;
  host_count: number;
}

export interface DigestRequest {
  mode: NotificationMode;
  target_id: string;
  template_id: string;
  group_ids: string[];
  /** Replaces the resolved list outright when present. */
  to_override?: string[];
  cc_override?: string[];
}

export interface DigestPreview {
  to: string[];
  cc: string[];
  subject: string;
  html: string;
  text: string;
  vulnerability_count: number;
}

export interface NotificationBatch {
  id: string;
  mode: NotificationMode;
  lob_id: string | null;
  oem_id: string | null;
  template_id: string | null;
  subject: string;
  to_addresses: string[];
  cc_addresses: string[];
  vulnerability_count: number;
  status: "sent" | "failed";
  error_message: string | null;
  sent_at: string;
  target_name: string | null;
}

export interface BatchItem {
  vulnerability_group_id: string;
  vulnerability_name: string;
  lob: string;
  max_severity: string;
}

export interface NotificationBatchDetail extends NotificationBatch {
  body_html: string;
  items: BatchItem[];
}

export async function getFieldCatalog(): Promise<FieldCategory[]> {
  const { data } = await apiClient.get<FieldCategory[]>(
    "/api/notifications/field-catalog"
  );
  return data;
}

export async function listEmailTemplates(
  mode?: NotificationMode
): Promise<EmailTemplate[]> {
  const { data } = await apiClient.get<EmailTemplate[]>("/api/email-templates", {
    params: mode ? { mode } : undefined,
  });
  return data;
}

export async function createEmailTemplate(
  body: EmailTemplateInput
): Promise<EmailTemplate> {
  const { data } = await apiClient.post<EmailTemplate>("/api/email-templates", body);
  return data;
}

export async function updateEmailTemplate(
  id: string,
  body: Partial<Omit<EmailTemplateInput, "mode">>
): Promise<EmailTemplate> {
  const { data } = await apiClient.patch<EmailTemplate>(
    `/api/email-templates/${id}`,
    body
  );
  return data;
}

export async function deleteEmailTemplate(id: string): Promise<void> {
  await apiClient.delete(`/api/email-templates/${id}`);
}

export async function listCandidates(
  mode: NotificationMode,
  targetId: string
): Promise<Candidate[]> {
  const { data } = await apiClient.get<Candidate[]>("/api/notifications/candidates", {
    params: { mode, target_id: targetId },
  });
  return data;
}

export async function previewDigest(body: DigestRequest): Promise<DigestPreview> {
  const { data } = await apiClient.post<DigestPreview>(
    "/api/notifications/preview",
    body
  );
  return data;
}

export async function sendDigest(body: DigestRequest): Promise<NotificationBatch> {
  const { data } = await apiClient.post<NotificationBatch>(
    "/api/notifications/send",
    body
  );
  return data;
}

export async function listBatches(params: {
  mode?: NotificationMode;
  lob_id?: string;
  oem_id?: string;
  status?: string;
} = {}): Promise<NotificationBatch[]> {
  const { data } = await apiClient.get<NotificationBatch[]>(
    "/api/notifications/batches",
    { params }
  );
  return data;
}

export async function getBatch(id: string): Promise<NotificationBatchDetail> {
  const { data } = await apiClient.get<NotificationBatchDetail>(
    `/api/notifications/batches/${id}`
  );
  return data;
}
```

- [ ] **Step 4: Verify**

```bash
cd frontend && npm run build
```

Expected: clean. The modules are not imported anywhere yet, so this only proves they typecheck.

---

## Task 19: SPOC directory — Types and LOB contacts

Follow the idiom in `LinesOfBusinessPage.tsx`: MUI `Table` for CRUD lists (not `DataGrid`, which is reserved for the large vulnerability tables), `useQuery`/`useMutation` with `invalidateQueries`, `PageHeader` with `title`/`description`/`actions`, and `Panel` for content blocks.

**Files:**
- Create: `frontend/src/components/spoc/SpocFormDialog.tsx`, `frontend/src/components/spoc/SpocTypesTab.tsx`, `frontend/src/components/spoc/LobSpocsTab.tsx`, `frontend/src/pages/SpocDirectoryPage.tsx`

**Interfaces:**
- Consumes: everything from `src/api/spocs.ts` (Task 18), `listLobs` from `src/api/client.ts`.
- Produces: `<SpocFormDialog target={{kind, id, name}} .../>`, `<SpocTypesTab />`, `<LobSpocsTab />`, `<SpocDirectoryPage />`. Task 20 adds two more tabs to the same page.

- [ ] **Step 1: Write the shared contact dialog**

Create `frontend/src/components/spoc/SpocFormDialog.tsx`:

```tsx
import { useEffect, useState } from "react";
import {
  Alert, Button, Dialog, DialogActions, DialogContent, DialogTitle,
  MenuItem, Stack, TextField,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Spoc, SpocScope, createSpoc, listSpocTypes, updateSpoc } from "../../api/spocs";

/** Which side of the directory this contact belongs to. A LOB contact and an OEM contact
 * differ only in this, so one dialog serves both. */
export type SpocTarget = { kind: SpocScope; id: string; name: string };

export function SpocFormDialog({
  open, target, editing, onClose,
}: {
  open: boolean;
  target: SpocTarget;
  editing: Spoc | null;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [typeId, setTypeId] = useState("");

  const typesQuery = useQuery({
    queryKey: ["spoc-types", target.kind],
    queryFn: () => listSpocTypes(target.kind),
    enabled: open,
  });

  useEffect(() => {
    if (!open) return;
    setName(editing?.name ?? "");
    setEmail(editing?.email ?? "");
    setTypeId(editing?.spoc_type_id ?? "");
  }, [open, editing]);

  const save = useMutation({
    mutationFn: () =>
      editing
        ? updateSpoc(editing.id, { name, email, spoc_type_id: typeId })
        : createSpoc({
            name,
            email,
            spoc_type_id: typeId,
            ...(target.kind === "lob" ? { lob_id: target.id } : { oem_id: target.id }),
          }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["spocs"] });
      onClose();
    },
  });

  const types = typesQuery.data ?? [];
  const canSave = name.trim() !== "" && email.trim() !== "" && typeId !== "";

  return (
    <Dialog open={open} onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>
        {editing ? "Edit contact" : `Add contact for ${target.name}`}
      </DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 1 }}>
          <TextField
            label="Name" size="small" fullWidth autoFocus
            value={name} onChange={(e) => setName(e.target.value)}
          />
          <TextField
            label="Email" size="small" fullWidth type="email"
            value={email} onChange={(e) => setEmail(e.target.value)}
          />
          <TextField
            select label="Contact type" size="small" fullWidth
            value={typeId} onChange={(e) => setTypeId(e.target.value)}
            helperText={
              types.length === 0
                ? "No contact types defined for this scope yet — add one on the Types tab."
                : "Templates route To and Cc by contact type."
            }
          >
            {types.map((type) => (
              <MenuItem key={type.id} value={type.id}>{type.label}</MenuItem>
            ))}
          </TextField>
          {save.isError && (
            <Alert severity="error">
              {(save.error as any)?.response?.data?.detail ??
                (save.error as Error).message}
            </Alert>
          )}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>Cancel</Button>
        <Button
          variant="contained"
          disabled={!canSave || save.isPending}
          onClick={() => save.mutate()}
        >
          {editing ? "Save" : "Add contact"}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
```

- [ ] **Step 2: Write the Types tab**

Create `frontend/src/components/spoc/SpocTypesTab.tsx`:

```tsx
import { useState } from "react";
import {
  Alert, Button, Chip, IconButton, MenuItem, Stack, Table, TableBody, TableCell,
  TableHead, TableRow, TextField, Tooltip,
} from "@mui/material";
import DeleteOutlineIcon from "@mui/icons-material/DeleteOutline";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Panel, PanelEmptyState } from "../ui/Panel";
import {
  SpocScope, createSpocType, deleteSpocType, listSpocTypes,
} from "../../api/spocs";

export function SpocTypesTab() {
  const queryClient = useQueryClient();
  const [label, setLabel] = useState("");
  const [scope, setScope] = useState<SpocScope>("lob");

  const typesQuery = useQuery({ queryKey: ["spoc-types"], queryFn: () => listSpocTypes() });

  const create = useMutation({
    mutationFn: () => createSpocType({ label, scope }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["spoc-types"] });
      setLabel("");
    },
  });

  const remove = useMutation({
    mutationFn: (id: string) => deleteSpocType(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["spoc-types"] }),
  });

  const types = typesQuery.data ?? [];

  return (
    <Stack spacing={3}>
      <Panel
        title="Add a contact type"
        subtitle="Types are how templates decide who is addressed and who is copied. A LOB-scoped type can only be used on a line of business; an OEM-scoped type only on a vendor."
      >
        <Stack direction="row" spacing={2} alignItems="flex-start">
          <TextField
            label="Label" size="small" sx={{ flex: 1 }}
            value={label} onChange={(e) => setLabel(e.target.value)}
          />
          <TextField
            select label="Scope" size="small" sx={{ width: 200 }}
            value={scope} onChange={(e) => setScope(e.target.value as SpocScope)}
          >
            <MenuItem value="lob">Line of business</MenuItem>
            <MenuItem value="oem">OEM</MenuItem>
          </TextField>
          <Button
            variant="contained"
            disabled={label.trim() === "" || create.isPending}
            onClick={() => create.mutate()}
          >
            Add type
          </Button>
        </Stack>
        {create.isError && (
          <Alert severity="error" sx={{ mt: 2 }}>
            {(create.error as any)?.response?.data?.detail ??
              (create.error as Error).message}
          </Alert>
        )}
      </Panel>

      <Panel title="Contact types">
        {remove.isError && (
          <Alert severity="error" sx={{ mb: 2 }}>
            {(remove.error as any)?.response?.data?.detail ??
              (remove.error as Error).message}
          </Alert>
        )}
        {types.length === 0 ? (
          <PanelEmptyState message="No contact types yet." />
        ) : (
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Label</TableCell>
                <TableCell>Key</TableCell>
                <TableCell>Scope</TableCell>
                <TableCell align="right" />
              </TableRow>
            </TableHead>
            <TableBody>
              {types.map((type) => (
                <TableRow key={type.id}>
                  <TableCell>
                    {type.label}
                    {type.is_system && (
                      <Chip label="Built in" size="small" sx={{ ml: 1 }} />
                    )}
                  </TableCell>
                  <TableCell>
                    <code>{type.key}</code>
                  </TableCell>
                  <TableCell>{type.scope === "lob" ? "Line of business" : "OEM"}</TableCell>
                  <TableCell align="right">
                    <Tooltip
                      title={
                        type.is_system
                          ? "Built-in types cannot be deleted"
                          : "Delete this type"
                      }
                    >
                      <span>
                        <IconButton
                          size="small"
                          disabled={type.is_system || remove.isPending}
                          onClick={() => remove.mutate(type.id)}
                        >
                          <DeleteOutlineIcon fontSize="small" />
                        </IconButton>
                      </span>
                    </Tooltip>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Panel>
    </Stack>
  );
}
```

- [ ] **Step 3: Write the LOB contacts tab**

Create `frontend/src/components/spoc/LobSpocsTab.tsx`:

```tsx
import { useState } from "react";
import {
  Alert, Button, Chip, IconButton, MenuItem, Stack, Switch, Table, TableBody,
  TableCell, TableHead, TableRow, TextField,
} from "@mui/material";
import DeleteOutlineIcon from "@mui/icons-material/DeleteOutline";
import EditOutlinedIcon from "@mui/icons-material/EditOutlined";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Panel, PanelEmptyState } from "../ui/Panel";
import { SpocFormDialog } from "./SpocFormDialog";
import { Spoc, deleteSpoc, listSpocs, updateSpoc } from "../../api/spocs";
import { listLobs } from "../../api/client";

export function LobSpocsTab() {
  const queryClient = useQueryClient();
  const [lobId, setLobId] = useState("");
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<Spoc | null>(null);

  const lobsQuery = useQuery({ queryKey: ["lobs"], queryFn: () => listLobs(false) });
  const lobs = lobsQuery.data ?? [];
  const selected = lobs.find((lob) => lob.id === lobId);

  const spocsQuery = useQuery({
    queryKey: ["spocs", "lob", lobId],
    queryFn: () => listSpocs({ lob_id: lobId }),
    enabled: lobId !== "",
  });

  const toggleActive = useMutation({
    mutationFn: (spoc: Spoc) => updateSpoc(spoc.id, { is_active: !spoc.is_active }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["spocs"] }),
  });

  const remove = useMutation({
    mutationFn: (id: string) => deleteSpoc(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["spocs"] }),
  });

  const spocs = spocsQuery.data ?? [];

  return (
    <Stack spacing={3}>
      <Panel
        title="Contacts by line of business"
        subtitle="Who a LOB digest is addressed to. Deactivate a contact to keep the record but stop mailing them."
        actions={
          <Button
            variant="contained"
            disabled={!selected}
            onClick={() => { setEditing(null); setDialogOpen(true); }}
          >
            Add contact
          </Button>
        }
      >
        <TextField
          select label="Line of business" size="small" sx={{ width: 320, mb: 2 }}
          value={lobId} onChange={(e) => setLobId(e.target.value)}
        >
          {lobs.map((lob) => (
            <MenuItem key={lob.id} value={lob.id}>{lob.name}</MenuItem>
          ))}
        </TextField>

        {remove.isError && (
          <Alert severity="error" sx={{ mb: 2 }}>
            {(remove.error as Error).message}
          </Alert>
        )}

        {!selected ? (
          <PanelEmptyState message="Pick a line of business to see its contacts." />
        ) : spocs.length === 0 ? (
          <PanelEmptyState
            message={`No contacts for ${selected.name} yet. A LOB digest to this line of business would reach nobody.`}
          />
        ) : (
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Name</TableCell>
                <TableCell>Email</TableCell>
                <TableCell>Type</TableCell>
                <TableCell>Active</TableCell>
                <TableCell align="right" />
              </TableRow>
            </TableHead>
            <TableBody>
              {spocs.map((spoc) => (
                <TableRow key={spoc.id}>
                  <TableCell>{spoc.name}</TableCell>
                  <TableCell>{spoc.email}</TableCell>
                  <TableCell>
                    <Chip label={spoc.spoc_type_label} size="small" />
                  </TableCell>
                  <TableCell>
                    <Switch
                      size="small"
                      checked={spoc.is_active}
                      onChange={() => toggleActive.mutate(spoc)}
                    />
                  </TableCell>
                  <TableCell align="right">
                    <IconButton
                      size="small"
                      onClick={() => { setEditing(spoc); setDialogOpen(true); }}
                    >
                      <EditOutlinedIcon fontSize="small" />
                    </IconButton>
                    <IconButton size="small" onClick={() => remove.mutate(spoc.id)}>
                      <DeleteOutlineIcon fontSize="small" />
                    </IconButton>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Panel>

      {selected && (
        <SpocFormDialog
          open={dialogOpen}
          target={{ kind: "lob", id: selected.id, name: selected.name }}
          editing={editing}
          onClose={() => setDialogOpen(false)}
        />
      )}
    </Stack>
  );
}
```

- [ ] **Step 4: Write the page shell**

Create `frontend/src/pages/SpocDirectoryPage.tsx`. Tabs three and four arrive in Task 20 — leave their entries out for now rather than stubbing them:

```tsx
import { useState } from "react";
import { Stack, Tab, Tabs } from "@mui/material";
import { PageHeader } from "../components/layout/PageHeader";
import { LobSpocsTab } from "../components/spoc/LobSpocsTab";
import { SpocTypesTab } from "../components/spoc/SpocTypesTab";

export function SpocDirectoryPage() {
  const [tab, setTab] = useState(0);

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Contacts"
        description="Who gets told about a vulnerability. Line-of-business contacts are addressed directly; OEM contacts are shared across every LOB."
      />
      <Tabs value={tab} onChange={(_, value) => setTab(value)}>
        <Tab label="Types" />
        <Tab label="LOB contacts" />
      </Tabs>
      {tab === 0 && <SpocTypesTab />}
      {tab === 1 && <LobSpocsTab />}
    </Stack>
  );
}
```

- [ ] **Step 5: Wire a temporary route**

In `frontend/src/App.tsx`, add the import and a route inside the `AppShell` block so the page is reachable while building. Nav placement is finalised in Task 24:

```tsx
<Route path="/contacts" element={<SpocDirectoryPage />} />
```

- [ ] **Step 6: Verify**

```bash
cd frontend && npm run build
```

Expected: clean.

```bash
docker compose restart frontend
```

Open `http://localhost:5173/contacts`. Confirm: the Types tab lists the five seeded types with "Built in" chips and disabled delete buttons; adding a type works; deleting a type that a contact uses shows the 409 message. On LOB contacts, pick a LOB, add a contact, toggle Active, and confirm the row survives a reload.

---

## Task 20: SPOC directory — OEM contacts and the unmapped queue

**Files:**
- Create: `frontend/src/components/spoc/OemSpocsTab.tsx`, `frontend/src/components/spoc/UnmappedOemsTab.tsx`
- Modify: `frontend/src/pages/SpocDirectoryPage.tsx`

**Interfaces:**
- Consumes: `SpocFormDialog` (Task 19); `listOems`, `createOem`, `addOemAlias`, `deleteOemAlias`, `listUnmappedOems`, `mapOemValue` (Task 18).
- Produces: `<OemSpocsTab />`, `<UnmappedOemsTab />`, both mounted on `SpocDirectoryPage`.

- [ ] **Step 1: Write the OEM contacts tab**

Create `frontend/src/components/spoc/OemSpocsTab.tsx`:

```tsx
import { useState } from "react";
import {
  Alert, Button, Chip, IconButton, MenuItem, Stack, Switch, Table, TableBody,
  TableCell, TableHead, TableRow, TextField, Typography,
} from "@mui/material";
import DeleteOutlineIcon from "@mui/icons-material/DeleteOutline";
import EditOutlinedIcon from "@mui/icons-material/EditOutlined";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Panel, PanelEmptyState } from "../ui/Panel";
import { SpocFormDialog } from "./SpocFormDialog";
import {
  Spoc, addOemAlias, createOem, deleteOemAlias, deleteSpoc, listOems, listSpocs,
  updateSpoc,
} from "../../api/spocs";

export function OemSpocsTab() {
  const queryClient = useQueryClient();
  const [oemId, setOemId] = useState("");
  const [newOemName, setNewOemName] = useState("");
  const [newAlias, setNewAlias] = useState("");
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<Spoc | null>(null);

  const oemsQuery = useQuery({ queryKey: ["oems"], queryFn: () => listOems() });
  const oems = oemsQuery.data ?? [];
  const selected = oems.find((oem) => oem.id === oemId);

  const spocsQuery = useQuery({
    queryKey: ["spocs", "oem", oemId],
    queryFn: () => listSpocs({ oem_id: oemId }),
    enabled: oemId !== "",
  });

  const invalidateOems = () => queryClient.invalidateQueries({ queryKey: ["oems"] });

  const create = useMutation({
    mutationFn: () => createOem(newOemName),
    onSuccess: (oem) => { invalidateOems(); setNewOemName(""); setOemId(oem.id); },
  });

  const addAlias = useMutation({
    mutationFn: () => addOemAlias(oemId, newAlias),
    onSuccess: () => { invalidateOems(); setNewAlias(""); },
  });

  const removeAlias = useMutation({
    mutationFn: (aliasId: string) => deleteOemAlias(oemId, aliasId),
    onSuccess: invalidateOems,
  });

  const toggleActive = useMutation({
    mutationFn: (spoc: Spoc) => updateSpoc(spoc.id, { is_active: !spoc.is_active }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["spocs"] }),
  });

  const removeSpoc = useMutation({
    mutationFn: (id: string) => deleteSpoc(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["spocs"] }),
  });

  const errorOf = (m: { error: unknown }) =>
    (m.error as any)?.response?.data?.detail ?? (m.error as Error | null)?.message;

  const spocs = spocsQuery.data ?? [];

  return (
    <Stack spacing={3}>
      <Panel
        title="Add an OEM"
        subtitle="Vendors are usually created from the Unmapped OEMs tab. Add one by hand when you know a vendor is coming before any data mentions it."
      >
        <Stack direction="row" spacing={2}>
          <TextField
            label="Vendor name" size="small" sx={{ flex: 1 }}
            value={newOemName} onChange={(e) => setNewOemName(e.target.value)}
          />
          <Button
            variant="contained"
            disabled={newOemName.trim() === "" || create.isPending}
            onClick={() => create.mutate()}
          >
            Add OEM
          </Button>
        </Stack>
        {create.isError && <Alert severity="error" sx={{ mt: 2 }}>{errorOf(create)}</Alert>}
      </Panel>

      <Panel
        title="Contacts by OEM"
        subtitle="Shared across every line of business — one contact list per vendor."
        actions={
          <Button
            variant="contained"
            disabled={!selected}
            onClick={() => { setEditing(null); setDialogOpen(true); }}
          >
            Add contact
          </Button>
        }
      >
        <TextField
          select label="OEM" size="small" sx={{ width: 320, mb: 2 }}
          value={oemId} onChange={(e) => setOemId(e.target.value)}
        >
          {oems.map((oem) => (
            <MenuItem key={oem.id} value={oem.id}>
              {oem.canonical_name} ({oem.spoc_count})
            </MenuItem>
          ))}
        </TextField>

        {selected && (
          <Stack spacing={1} sx={{ mb: 2 }}>
            <Typography variant="body2" color="text.secondary">
              Also recognised as — these are the spellings in uploaded data that route here.
            </Typography>
            <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
              {selected.aliases.map((alias) => (
                <Chip
                  key={alias.id}
                  label={alias.alias}
                  size="small"
                  onDelete={
                    selected.aliases.length > 1
                      ? () => removeAlias.mutate(alias.id)
                      : undefined
                  }
                />
              ))}
            </Stack>
            <Stack direction="row" spacing={1}>
              <TextField
                label="Add a spelling" size="small" sx={{ width: 260 }}
                value={newAlias} onChange={(e) => setNewAlias(e.target.value)}
              />
              <Button
                disabled={newAlias.trim() === "" || addAlias.isPending}
                onClick={() => addAlias.mutate()}
              >
                Add
              </Button>
            </Stack>
            {addAlias.isError && <Alert severity="error">{errorOf(addAlias)}</Alert>}
            {removeAlias.isError && <Alert severity="error">{errorOf(removeAlias)}</Alert>}
          </Stack>
        )}

        {!selected ? (
          <PanelEmptyState message="Pick an OEM to see its contacts." />
        ) : spocs.length === 0 ? (
          <PanelEmptyState
            message={`No contacts for ${selected.canonical_name} yet. This vendor would not be copied on any digest.`}
          />
        ) : (
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Name</TableCell>
                <TableCell>Email</TableCell>
                <TableCell>Type</TableCell>
                <TableCell>Active</TableCell>
                <TableCell align="right" />
              </TableRow>
            </TableHead>
            <TableBody>
              {spocs.map((spoc) => (
                <TableRow key={spoc.id}>
                  <TableCell>{spoc.name}</TableCell>
                  <TableCell>{spoc.email}</TableCell>
                  <TableCell><Chip label={spoc.spoc_type_label} size="small" /></TableCell>
                  <TableCell>
                    <Switch
                      size="small" checked={spoc.is_active}
                      onChange={() => toggleActive.mutate(spoc)}
                    />
                  </TableCell>
                  <TableCell align="right">
                    <IconButton
                      size="small"
                      onClick={() => { setEditing(spoc); setDialogOpen(true); }}
                    >
                      <EditOutlinedIcon fontSize="small" />
                    </IconButton>
                    <IconButton size="small" onClick={() => removeSpoc.mutate(spoc.id)}>
                      <DeleteOutlineIcon fontSize="small" />
                    </IconButton>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Panel>

      {selected && (
        <SpocFormDialog
          open={dialogOpen}
          target={{ kind: "oem", id: selected.id, name: selected.canonical_name }}
          editing={editing}
          onClose={() => setDialogOpen(false)}
        />
      )}
    </Stack>
  );
}
```

- [ ] **Step 2: Write the unmapped queue**

Create `frontend/src/components/spoc/UnmappedOemsTab.tsx`:

```tsx
import { useState } from "react";
import {
  Alert, Button, Chip, MenuItem, Stack, Table, TableBody, TableCell, TableHead,
  TableRow, TextField, Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Panel, PanelEmptyState } from "../ui/Panel";
import { UnmappedOem, listOems, listUnmappedOems, mapOemValue } from "../../api/spocs";

export function UnmappedOemsTab() {
  const queryClient = useQueryClient();
  const [mapTo, setMapTo] = useState<Record<string, string>>({});

  const unmappedQuery = useQuery({
    queryKey: ["oems", "unmapped"],
    queryFn: () => listUnmappedOems(),
  });
  const oemsQuery = useQuery({ queryKey: ["oems"], queryFn: () => listOems() });

  const map = useMutation({
    mutationFn: ({ value, oemId }: { value: string; oemId?: string }) =>
      mapOemValue(value, oemId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["oems"] });
    },
  });

  const rows = unmappedQuery.data ?? [];
  const oems = oemsQuery.data ?? [];

  return (
    <Panel
      title="Unmapped OEM names"
      subtitle="Vendor spellings found in inventory and scan data that no OEM recognises. Until a name is mapped, vulnerabilities carrying it cannot copy a vendor contact."
    >
      {map.isError && (
        <Alert severity="error" sx={{ mb: 2 }}>
          {(map.error as any)?.response?.data?.detail ?? (map.error as Error).message}
        </Alert>
      )}
      {rows.length === 0 ? (
        <PanelEmptyState message="Every OEM name in your data is mapped." />
      ) : (
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>Name in data</TableCell>
              <TableCell>Seen</TableCell>
              <TableCell>Lines of business</TableCell>
              <TableCell sx={{ width: 420 }}>Action</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {rows.map((row: UnmappedOem) => (
              <TableRow key={row.normalized}>
                <TableCell>
                  <Typography variant="body2">{row.value}</Typography>
                  <Typography variant="caption" color="text.secondary">
                    matches as <code>{row.normalized}</code>
                  </Typography>
                </TableCell>
                <TableCell>{row.occurrences}</TableCell>
                <TableCell>
                  <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap>
                    {row.lobs.map((lob) => (
                      <Chip key={lob} label={lob} size="small" />
                    ))}
                  </Stack>
                </TableCell>
                <TableCell>
                  <Stack direction="row" spacing={1} alignItems="center">
                    <TextField
                      select size="small" sx={{ width: 200 }}
                      label="Map to existing"
                      value={mapTo[row.normalized] ?? ""}
                      onChange={(e) =>
                        setMapTo({ ...mapTo, [row.normalized]: e.target.value })
                      }
                    >
                      {oems.map((oem) => (
                        <MenuItem key={oem.id} value={oem.id}>
                          {oem.canonical_name}
                        </MenuItem>
                      ))}
                    </TextField>
                    <Button
                      size="small"
                      disabled={!mapTo[row.normalized] || map.isPending}
                      onClick={() =>
                        map.mutate({ value: row.value, oemId: mapTo[row.normalized] })
                      }
                    >
                      Map
                    </Button>
                    <Button
                      size="small"
                      disabled={map.isPending}
                      onClick={() => map.mutate({ value: row.value })}
                    >
                      Create as new
                    </Button>
                  </Stack>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </Panel>
  );
}
```

`onSuccess` invalidates the `["oems"]` prefix, which covers both `["oems"]` and `["oems","unmapped"]` — the mapped row disappears from the queue and the new alias shows up on the OEM tab without a second invalidation.

- [ ] **Step 3: Mount the two tabs**

In `frontend/src/pages/SpocDirectoryPage.tsx`, add the imports and extend the tab list:

```tsx
        <Tab label="Types" />
        <Tab label="LOB contacts" />
        <Tab label="OEM contacts" />
        <Tab label="Unmapped OEMs" />
```

```tsx
      {tab === 2 && <OemSpocsTab />}
      {tab === 3 && <UnmappedOemsTab />}
```

- [ ] **Step 4: Verify**

```bash
cd frontend && npm run build
```

Expected: clean.

Open `http://localhost:5173/contacts` on the Unmapped OEMs tab. It should list the vendor names actually present in your uploaded inventory. Map one to a new OEM with "Create as new", confirm it leaves the queue, then switch to OEM contacts and confirm the new vendor is selectable with its alias chip. Add a contact to it.

---

## Task 21: OEM contacts on the LOB workspace

The spec's entry point: an admin looking at one LOB's inventory should be able to add a vendor contact without leaving for the directory.

**Files:**
- Create: `frontend/src/components/lob/OemContactsSection.tsx`
- Modify: `frontend/src/pages/LobWorkspacePage.tsx`

**Interfaces:**
- Consumes: `listUnmappedOems(lobId)`, `listOems`, `listSpocs`, `SpocFormDialog`.
- Produces: `<OemContactsSection lobId={...} lobName={...} />`.

- [ ] **Step 1: Write the section**

Create `frontend/src/components/lob/OemContactsSection.tsx`:

```tsx
import { useState } from "react";
import {
  Button, Chip, Stack, Table, TableBody, TableCell, TableHead, TableRow, Typography,
} from "@mui/material";
import { Link as RouterLink } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Panel, PanelEmptyState } from "../ui/Panel";
import { SpocFormDialog } from "../spoc/SpocFormDialog";
import { Oem, listOems, listSpocs, listUnmappedOems } from "../../api/spocs";

/**
 * The OEMs present in one LOB's data, and whether each has a vendor contact.
 *
 * A vendor named here is global - adding a contact from this screen adds it for every LOB,
 * which is stated in the panel subtitle so nobody expects a LOB-local vendor contact.
 */
export function OemContactsSection({
  lobId,
  lobName,
}: {
  lobId: string;
  lobName: string;
}) {
  const [target, setTarget] = useState<Oem | null>(null);

  const oemsQuery = useQuery({ queryKey: ["oems"], queryFn: () => listOems() });
  const unmappedQuery = useQuery({
    queryKey: ["oems", "unmapped", lobId],
    queryFn: () => listUnmappedOems(lobId),
  });
  const spocsQuery = useQuery({
    queryKey: ["spocs", "oem", "all"],
    queryFn: () => listSpocs({ scope: "oem" }),
  });

  const oems = oemsQuery.data ?? [];
  const unmapped = unmappedQuery.data ?? [];
  const spocs = spocsQuery.data ?? [];

  // An OEM belongs on this LOB's list when this LOB's data mentions one of its aliases.
  // The unmapped query already answers the other half - names with no OEM at all.
  const countsByOem = new Map<string, number>();
  for (const spoc of spocs) {
    if (spoc.oem_id) {
      countsByOem.set(spoc.oem_id, (countsByOem.get(spoc.oem_id) ?? 0) + 1);
    }
  }

  return (
    <>
      <Panel
        title="OEM contacts"
        subtitle={`Vendors appearing in ${lobName}'s inventory and scans. Vendor contacts are shared across every line of business.`}
      >
        <Table size="small">
          <TableHead>
            <TableRow>
              <TableCell>Vendor</TableCell>
              <TableCell>Status</TableCell>
              <TableCell>Contacts</TableCell>
              <TableCell align="right" />
            </TableRow>
          </TableHead>
          <TableBody>
            {oems.map((oem) => (
              <TableRow key={oem.id}>
                <TableCell>{oem.canonical_name}</TableCell>
                <TableCell>
                  <Chip label="In registry" size="small" />
                </TableCell>
                <TableCell>{countsByOem.get(oem.id) ?? 0}</TableCell>
                <TableCell align="right">
                  <Button size="small" onClick={() => setTarget(oem)}>
                    Add OEM SPOC
                  </Button>
                </TableCell>
              </TableRow>
            ))}
            {unmapped.map((row) => (
              <TableRow key={row.normalized}>
                <TableCell>{row.value}</TableCell>
                <TableCell>
                  <Chip label="Not in registry" size="small" color="warning" />
                </TableCell>
                <TableCell>—</TableCell>
                <TableCell align="right">
                  <Button
                    size="small"
                    component={RouterLink}
                    to="/contacts"
                    state={{ tab: 3 }}
                  >
                    Map this vendor
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {oems.length === 0 && unmapped.length === 0 && (
          <PanelEmptyState message="No OEM names found in this LOB's data yet." />
        )}
        <Typography variant="caption" color="text.secondary" sx={{ mt: 1 }}>
          A vendor must be in the registry before it can hold contacts. Unrecognised
          spellings are mapped on the Contacts screen.
        </Typography>
      </Panel>

      {target && (
        <SpocFormDialog
          open
          target={{ kind: "oem", id: target.id, name: target.canonical_name }}
          editing={null}
          onClose={() => setTarget(null)}
        />
      )}
    </>
  );
}
```

- [ ] **Step 2: Mount it**

In `frontend/src/pages/LobWorkspacePage.tsx`, import the section and render it inside the page's existing `Stack`, after the inventory block. The page already has the LOB's `id` and `name` in scope — reuse those variables rather than adding a query:

```tsx
<OemContactsSection lobId={lob.id} lobName={lob.name} />
```

Read the file first and match how neighbouring sections are placed (`Stack` spacing, whether they sit inside a grid). If the LOB object is named something other than `lob`, use the local name.

- [ ] **Step 3: Verify**

```bash
cd frontend && npm run build
```

Expected: clean.

Open a LOB workspace at `http://localhost:5173/lobs/<id>`. The OEM contacts panel lists registry vendors and, separately, unrecognised spellings from that LOB's data with a "Not in registry" chip. "Add OEM SPOC" opens the dialog with OEM-scoped types only. Add one, then confirm it also shows on the Contacts screen's OEM tab — proving the contact is global, not LOB-local.

---

## Task 22: Template editor

**Files:**
- Create: `frontend/src/components/notifications/RichTextEditor.tsx`, `frontend/src/components/notifications/FieldCategoryPicker.tsx`, `frontend/src/pages/EmailTemplatesPage.tsx`
- Modify: `frontend/src/App.tsx`

**Interfaces:**
- Consumes: `getFieldCatalog`, `listEmailTemplates`, `createEmailTemplate`, `updateEmailTemplate`, `deleteEmailTemplate` (Task 18); `listSpocTypes` (Task 18).
- Produces: `<RichTextEditor value onChange label />`, `<FieldCategoryPicker categories selectedKeys onChange />`, `<EmailTemplatesPage />`.

- [ ] **Step 1: Write the editor**

Create `frontend/src/components/notifications/RichTextEditor.tsx`:

```tsx
import { useEffect } from "react";
import { Box, Divider, Stack, ToggleButton, ToggleButtonGroup, Typography } from "@mui/material";
import FormatBoldIcon from "@mui/icons-material/FormatBold";
import FormatItalicIcon from "@mui/icons-material/FormatItalic";
import FormatListBulletedIcon from "@mui/icons-material/FormatListBulleted";
import FormatListNumberedIcon from "@mui/icons-material/FormatListNumbered";
import Link from "@tiptap/extension-link";
import StarterKit from "@tiptap/starter-kit";
import { EditorContent, useEditor } from "@tiptap/react";
import { COLOR, SPACE } from "../../theme/stitch";

/**
 * Rich text for the intro and outro of a digest.
 *
 * The toolbar is deliberately four buttons: the backend strips everything outside a small
 * allowlist on save, so offering colours or tables here would let an admin compose
 * formatting that silently disappears.
 */
export function RichTextEditor({
  value,
  onChange,
  label,
  placeholder,
}: {
  value: string;
  onChange: (html: string) => void;
  label: string;
  placeholder?: string;
}) {
  const editor = useEditor({
    extensions: [
      StarterKit.configure({ heading: { levels: [2, 3] } }),
      Link.configure({ openOnClick: false, protocols: ["http", "https", "mailto"] }),
    ],
    content: value,
    onUpdate: ({ editor: instance }) => onChange(instance.getHTML()),
  });

  // Load an existing template into an editor that already exists. Guarded on inequality,
  // otherwise every keystroke would reset the cursor to the start.
  useEffect(() => {
    if (editor && value !== editor.getHTML()) {
      editor.commands.setContent(value, false);
    }
  }, [editor, value]);

  if (!editor) return null;

  return (
    <Stack spacing={1}>
      <Typography variant="body2" color="text.secondary">{label}</Typography>
      <Box sx={{ border: `1px solid ${COLOR.outlineVariant}`, borderRadius: "4px" }}>
        <ToggleButtonGroup size="small" sx={{ p: 0.5 }}>
          <ToggleButton
            value="bold" selected={editor.isActive("bold")}
            onClick={() => editor.chain().focus().toggleBold().run()}
          >
            <FormatBoldIcon fontSize="small" />
          </ToggleButton>
          <ToggleButton
            value="italic" selected={editor.isActive("italic")}
            onClick={() => editor.chain().focus().toggleItalic().run()}
          >
            <FormatItalicIcon fontSize="small" />
          </ToggleButton>
          <ToggleButton
            value="bullet" selected={editor.isActive("bulletList")}
            onClick={() => editor.chain().focus().toggleBulletList().run()}
          >
            <FormatListBulletedIcon fontSize="small" />
          </ToggleButton>
          <ToggleButton
            value="ordered" selected={editor.isActive("orderedList")}
            onClick={() => editor.chain().focus().toggleOrderedList().run()}
          >
            <FormatListNumberedIcon fontSize="small" />
          </ToggleButton>
        </ToggleButtonGroup>
        <Divider />
        <Box
          sx={{
            p: `${SPACE.md}px`,
            minHeight: 120,
            "& .ProseMirror": { outline: "none", minHeight: 100 },
            "& .ProseMirror p": { margin: "0 0 8px" },
          }}
        >
          <EditorContent editor={editor} />
        </Box>
      </Box>
      {placeholder && (
        <Typography variant="caption" color="text.secondary">{placeholder}</Typography>
      )}
    </Stack>
  );
}
```

- [ ] **Step 2: Write the category picker**

Create `frontend/src/components/notifications/FieldCategoryPicker.tsx`:

```tsx
import {
  Accordion, AccordionDetails, AccordionSummary, Checkbox, FormControlLabel, Stack,
  Typography,
} from "@mui/material";
import ExpandMoreIcon from "@mui/icons-material/ExpandMore";
import { FieldCategory } from "../../api/notifications";

/** Tick a category to take all its columns, or expand it and pick individually. */
export function FieldCategoryPicker({
  categories,
  selectedKeys,
  onChange,
}: {
  categories: FieldCategory[];
  selectedKeys: string[];
  onChange: (keys: string[]) => void;
}) {
  const selected = new Set(selectedKeys);

  const toggleCategory = (category: FieldCategory, checked: boolean) => {
    const next = new Set(selected);
    for (const key of category.field_keys) {
      if (checked) next.add(key);
      else next.delete(key);
    }
    onChange([...next]);
  };

  const toggleKey = (key: string, checked: boolean) => {
    const next = new Set(selected);
    if (checked) next.add(key);
    else next.delete(key);
    onChange([...next]);
  };

  return (
    <Stack spacing={1}>
      {categories.map((category) => {
        const chosen = category.field_keys.filter((key) => selected.has(key));
        const all = chosen.length === category.field_keys.length
          && category.field_keys.length > 0;
        return (
          <Accordion key={category.key} disableGutters>
            <AccordionSummary expandIcon={<ExpandMoreIcon />}>
              <FormControlLabel
                onClick={(event) => event.stopPropagation()}
                control={
                  <Checkbox
                    checked={all}
                    indeterminate={chosen.length > 0 && !all}
                    onChange={(e) => toggleCategory(category, e.target.checked)}
                  />
                }
                label={
                  <Typography variant="body2">
                    {category.label}{" "}
                    <Typography component="span" variant="caption" color="text.secondary">
                      ({chosen.length}/{category.field_keys.length})
                    </Typography>
                  </Typography>
                }
              />
            </AccordionSummary>
            <AccordionDetails>
              <Stack>
                {category.field_keys.map((key) => (
                  <FormControlLabel
                    key={key}
                    control={
                      <Checkbox
                        size="small"
                        checked={selected.has(key)}
                        onChange={(e) => toggleKey(key, e.target.checked)}
                      />
                    }
                    label={
                      <Typography variant="body2">{category.labels[key] ?? key}</Typography>
                    }
                  />
                ))}
              </Stack>
            </AccordionDetails>
          </Accordion>
        );
      })}
    </Stack>
  );
}
```

- [ ] **Step 3: Write the templates page**

Create `frontend/src/pages/EmailTemplatesPage.tsx`:

```tsx
import { useEffect, useState } from "react";
import {
  Alert, Button, Chip, FormControlLabel, IconButton, List, ListItemButton,
  ListItemText, MenuItem, Stack, Switch, TextField, Typography,
} from "@mui/material";
import DeleteOutlineIcon from "@mui/icons-material/DeleteOutline";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import { Panel, PanelEmptyState } from "../components/ui/Panel";
import { FieldCategoryPicker } from "../components/notifications/FieldCategoryPicker";
import { RichTextEditor } from "../components/notifications/RichTextEditor";
import {
  EmailTemplate, NotificationMode, createEmailTemplate, deleteEmailTemplate,
  getFieldCatalog, listEmailTemplates, updateEmailTemplate,
} from "../api/notifications";
import { listSpocTypes } from "../api/spocs";

const TOKENS = ["{{lob}}", "{{oem}}", "{{count}}", "{{date}}", "{{severity_summary}}"];

const EMPTY = {
  name: "",
  mode: "lob" as NotificationMode,
  is_default: false,
  subject_template: "[{{lob}}] {{count}} open vulnerabilities",
  intro_html: "",
  outro_html: "",
  field_categories: [] as string[],
  field_keys: [] as string[],
  to_spoc_type_ids: [] as string[],
  cc_spoc_type_ids: [] as string[],
};

export function EmailTemplatesPage() {
  const queryClient = useQueryClient();
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [draft, setDraft] = useState({ ...EMPTY });

  const templatesQuery = useQuery({
    queryKey: ["email-templates"],
    queryFn: () => listEmailTemplates(),
  });
  const catalogQuery = useQuery({
    queryKey: ["field-catalog"],
    queryFn: getFieldCatalog,
  });
  const typesQuery = useQuery({ queryKey: ["spoc-types"], queryFn: () => listSpocTypes() });

  const templates = templatesQuery.data ?? [];
  const categories = catalogQuery.data ?? [];
  const allTypes = typesQuery.data ?? [];

  // In LOB mode the addressee is a line of business and the vendor is copied; OEM mode
  // inverts it. Offering the wrong scope in a list would produce a template that resolves
  // to nobody, which the API rejects anyway.
  const toScope = draft.mode === "lob" ? "lob" : "oem";
  const ccScope = draft.mode === "lob" ? "oem" : "lob";
  const toTypes = allTypes.filter((type) => type.scope === toScope);
  const ccTypes = allTypes.filter((type) => type.scope === ccScope);

  useEffect(() => {
    if (selectedId === null) {
      setDraft({ ...EMPTY });
      return;
    }
    const found = templates.find((template) => template.id === selectedId);
    if (found) {
      const { id, created_at, updated_at, ...rest } = found;
      setDraft(rest);
    }
  }, [selectedId, templates]);

  const invalidate = () =>
    queryClient.invalidateQueries({ queryKey: ["email-templates"] });

  const save = useMutation({
    mutationFn: () => {
      const { mode, ...withoutMode } = draft;
      return selectedId
        ? updateEmailTemplate(selectedId, withoutMode)
        : createEmailTemplate(draft);
    },
    onSuccess: (saved: EmailTemplate) => {
      invalidate();
      setSelectedId(saved.id);
    },
  });

  const remove = useMutation({
    mutationFn: (id: string) => deleteEmailTemplate(id),
    onSuccess: () => { invalidate(); setSelectedId(null); },
  });

  const canSave =
    draft.name.trim() !== "" &&
    draft.subject_template.trim() !== "" &&
    draft.field_keys.length > 0;

  const appendToken = (token: string) =>
    setDraft({ ...draft, subject_template: `${draft.subject_template}${token}` });

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Email templates"
        description="What a digest says, which columns it carries, and which contact types are addressed or copied."
        actions={
          <Button variant="contained" onClick={() => setSelectedId(null)}>
            New template
          </Button>
        }
      />

      <Stack direction={{ xs: "column", md: "row" }} spacing={3} alignItems="flex-start">
        <Panel title="Templates" height="auto">
          {templates.length === 0 ? (
            <PanelEmptyState message="No templates yet." />
          ) : (
            <List dense sx={{ minWidth: 260 }}>
              {templates.map((template) => (
                <ListItemButton
                  key={template.id}
                  selected={template.id === selectedId}
                  onClick={() => setSelectedId(template.id)}
                >
                  <ListItemText
                    primary={template.name}
                    secondary={template.mode === "lob" ? "LOB digest" : "OEM digest"}
                  />
                  {template.is_default && <Chip label="Default" size="small" />}
                  <IconButton
                    size="small"
                    onClick={(event) => {
                      event.stopPropagation();
                      remove.mutate(template.id);
                    }}
                  >
                    <DeleteOutlineIcon fontSize="small" />
                  </IconButton>
                </ListItemButton>
              ))}
            </List>
          )}
        </Panel>

        <Stack spacing={3} sx={{ flex: 1, minWidth: 0 }}>
          <Panel title={selectedId ? "Edit template" : "New template"}>
            <Stack spacing={2}>
              <Stack direction="row" spacing={2}>
                <TextField
                  label="Name" size="small" sx={{ flex: 1 }}
                  value={draft.name}
                  onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                />
                <TextField
                  select label="Mode" size="small" sx={{ width: 200 }}
                  value={draft.mode}
                  disabled={selectedId !== null}
                  helperText={selectedId ? "Mode cannot be changed" : undefined}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      mode: e.target.value as NotificationMode,
                      to_spoc_type_ids: [],
                      cc_spoc_type_ids: [],
                    })
                  }
                >
                  <MenuItem value="lob">LOB digest</MenuItem>
                  <MenuItem value="oem">OEM digest</MenuItem>
                </TextField>
              </Stack>

              <TextField
                label="Subject" size="small" fullWidth
                value={draft.subject_template}
                onChange={(e) =>
                  setDraft({ ...draft, subject_template: e.target.value })
                }
              />
              <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
                <Typography variant="caption" color="text.secondary" sx={{ pt: 0.5 }}>
                  Insert:
                </Typography>
                {TOKENS.map((token) => (
                  <Chip
                    key={token} label={token} size="small"
                    onClick={() => appendToken(token)}
                  />
                ))}
              </Stack>

              <RichTextEditor
                label="Intro"
                value={draft.intro_html}
                onChange={(html) => setDraft({ ...draft, intro_html: html })}
                placeholder="Appears above the table. Tokens work here too."
              />
              <RichTextEditor
                label="Outro"
                value={draft.outro_html}
                onChange={(html) => setDraft({ ...draft, outro_html: html })}
                placeholder="Appears below the table."
              />

              <FormControlLabel
                control={
                  <Switch
                    checked={draft.is_default}
                    onChange={(e) => setDraft({ ...draft, is_default: e.target.checked })}
                  />
                }
                label="Use as the default template for this mode"
              />

              {save.isError && (
                <Alert severity="error">
                  {(save.error as any)?.response?.data?.detail ??
                    (save.error as Error).message}
                </Alert>
              )}
              <Stack direction="row" justifyContent="flex-end">
                <Button
                  variant="contained"
                  disabled={!canSave || save.isPending}
                  onClick={() => save.mutate()}
                >
                  {selectedId ? "Save template" : "Create template"}
                </Button>
              </Stack>
            </Stack>
          </Panel>

          <Panel
            title="Columns"
            subtitle="Which fields each vulnerability row carries in the emailed table."
          >
            <FieldCategoryPicker
              categories={categories}
              selectedKeys={draft.field_keys}
              onChange={(keys) => setDraft({ ...draft, field_keys: keys })}
            />
            {draft.field_keys.length === 0 && (
              <Alert severity="warning" sx={{ mt: 2 }}>
                Pick at least one column — a digest with no columns cannot be saved.
              </Alert>
            )}
          </Panel>

          <Panel
            title="Recipients"
            subtitle={
              draft.mode === "lob"
                ? "LOB contacts of these types are addressed; OEM contacts of the Cc types are copied when their vendor appears in the selection."
                : "OEM contacts of these types are addressed; LOB contacts of the Cc types are copied when their line of business appears in the selection."
            }
          >
            <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
              <TextField
                select SelectProps={{ multiple: true }} label="To" size="small"
                sx={{ flex: 1 }} value={draft.to_spoc_type_ids}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    to_spoc_type_ids: e.target.value as unknown as string[],
                  })
                }
              >
                {toTypes.map((type) => (
                  <MenuItem key={type.id} value={type.id}>{type.label}</MenuItem>
                ))}
              </TextField>
              <TextField
                select SelectProps={{ multiple: true }} label="Cc" size="small"
                sx={{ flex: 1 }} value={draft.cc_spoc_type_ids}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    cc_spoc_type_ids: e.target.value as unknown as string[],
                  })
                }
              >
                {ccTypes.map((type) => (
                  <MenuItem key={type.id} value={type.id}>{type.label}</MenuItem>
                ))}
              </TextField>
            </Stack>
          </Panel>
        </Stack>
      </Stack>
    </Stack>
  );
}
```

- [ ] **Step 4: Add the route**

In `frontend/src/App.tsx`:

```tsx
<Route path="/notifications/templates" element={<EmailTemplatesPage />} />
```

- [ ] **Step 5: Verify**

```bash
cd frontend && npm run build
```

Expected: clean.

Open `http://localhost:5173/notifications/templates`. Create a LOB template: name it, tick the Risk & exploit category, pick a To type, save. Confirm it appears in the list. Reopen it and check the editors reload their content and Mode is disabled. Paste `<script>alert(1)</script>` into the intro via the browser's paste, save, reload — the script must be gone, proving write-time sanitization. Mark a second template default and confirm the first loses its Default chip.

---

## Task 23: Notification Center

**Files:**
- Create: `frontend/src/components/notifications/RecipientChips.tsx`, `frontend/src/components/notifications/VulnSelectionTable.tsx`, `frontend/src/pages/NotificationCenterPage.tsx`
- Modify: `frontend/src/App.tsx`

**Interfaces:**
- Consumes: `listCandidates`, `previewDigest`, `sendDigest`, `listEmailTemplates` (Task 18); `listOems` (Task 18); `listLobs` (client.ts).
- Produces: `<RecipientChips label values onChange />`, `<VulnSelectionTable candidates selectedIds onChange />`, `<NotificationCenterPage />`.

- [ ] **Step 1: Write the recipient chips**

Create `frontend/src/components/notifications/RecipientChips.tsx`:

```tsx
import { useState } from "react";
import { Box, Chip, Stack, TextField, Typography } from "@mui/material";

/** Resolved recipients, editable before sending. Enter or comma commits an address. */
export function RecipientChips({
  label,
  values,
  onChange,
}: {
  label: string;
  values: string[];
  onChange: (next: string[]) => void;
}) {
  const [entry, setEntry] = useState("");

  const commit = () => {
    const address = entry.trim().toLowerCase();
    if (address && !values.includes(address)) onChange([...values, address]);
    setEntry("");
  };

  return (
    <Stack spacing={1}>
      <Typography variant="body2" color="text.secondary">{label}</Typography>
      <Box>
        <Stack direction="row" spacing={0.5} flexWrap="wrap" useFlexGap sx={{ mb: 1 }}>
          {values.length === 0 && (
            <Typography variant="body2" color="error">
              Nobody — this digest cannot be sent.
            </Typography>
          )}
          {values.map((address) => (
            <Chip
              key={address}
              label={address}
              size="small"
              onDelete={() => onChange(values.filter((v) => v !== address))}
            />
          ))}
        </Stack>
        <TextField
          size="small" placeholder="Add an address" sx={{ width: 280 }}
          value={entry}
          onChange={(e) => setEntry(e.target.value)}
          onBlur={commit}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === ",") {
              e.preventDefault();
              commit();
            }
          }}
        />
      </Box>
    </Stack>
  );
}
```

- [ ] **Step 2: Write the selection table**

Create `frontend/src/components/notifications/VulnSelectionTable.tsx`:

```tsx
import {
  Checkbox, Table, TableBody, TableCell, TableHead, TableRow, Typography,
} from "@mui/material";
import { Candidate } from "../../api/notifications";
import { PanelEmptyState } from "../ui/Panel";

export function VulnSelectionTable({
  candidates,
  selectedIds,
  onChange,
}: {
  candidates: Candidate[];
  selectedIds: string[];
  onChange: (ids: string[]) => void;
}) {
  const selected = new Set(selectedIds);
  const allChecked = candidates.length > 0 && selected.size === candidates.length;

  if (candidates.length === 0) {
    return <PanelEmptyState message="No vulnerabilities match this target." />;
  }

  const toggleAll = (checked: boolean) =>
    onChange(checked ? candidates.map((c) => c.id) : []);

  const toggleOne = (id: string, checked: boolean) =>
    onChange(checked ? [...selectedIds, id] : selectedIds.filter((v) => v !== id));

  return (
    <Table size="small" stickyHeader>
      <TableHead>
        <TableRow>
          <TableCell padding="checkbox">
            <Checkbox
              checked={allChecked}
              indeterminate={selected.size > 0 && !allChecked}
              onChange={(e) => toggleAll(e.target.checked)}
            />
          </TableCell>
          <TableCell>Vulnerability</TableCell>
          <TableCell>LOB</TableCell>
          <TableCell>OEM</TableCell>
          <TableCell>Severity</TableCell>
          <TableCell>Solution status</TableCell>
          <TableCell align="right">Hosts</TableCell>
        </TableRow>
      </TableHead>
      <TableBody>
        {candidates.map((candidate) => (
          <TableRow key={candidate.id} hover>
            <TableCell padding="checkbox">
              <Checkbox
                checked={selected.has(candidate.id)}
                onChange={(e) => toggleOne(candidate.id, e.target.checked)}
              />
            </TableCell>
            <TableCell>
              <Typography variant="body2">{candidate.vulnerability_name}</Typography>
            </TableCell>
            <TableCell>{candidate.lob}</TableCell>
            <TableCell>{candidate.oem_vendor ?? "—"}</TableCell>
            <TableCell>{candidate.max_severity}</TableCell>
            <TableCell>{candidate.solution_status.replace(/_/g, " ")}</TableCell>
            <TableCell align="right">{candidate.host_count}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
```

- [ ] **Step 3: Write the page**

Create `frontend/src/pages/NotificationCenterPage.tsx`:

```tsx
import { useEffect, useState } from "react";
import {
  Alert, Box, Button, Dialog, DialogActions, DialogContent, DialogContentText,
  DialogTitle, MenuItem, Stack, TextField, ToggleButton, ToggleButtonGroup, Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import { Panel } from "../components/ui/Panel";
import { RecipientChips } from "../components/notifications/RecipientChips";
import { VulnSelectionTable } from "../components/notifications/VulnSelectionTable";
import {
  DigestRequest, NotificationMode, listCandidates, listEmailTemplates, previewDigest,
  sendDigest,
} from "../api/notifications";
import { listOems } from "../api/spocs";
import { listLobs } from "../api/client";
import { COLOR } from "../theme/stitch";

export function NotificationCenterPage() {
  const queryClient = useQueryClient();
  const [mode, setMode] = useState<NotificationMode>("lob");
  const [targetId, setTargetId] = useState("");
  const [templateId, setTemplateId] = useState("");
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [to, setTo] = useState<string[]>([]);
  const [cc, setCc] = useState<string[]>([]);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [sentMessage, setSentMessage] = useState<string | null>(null);

  const lobsQuery = useQuery({ queryKey: ["lobs"], queryFn: () => listLobs(false) });
  const oemsQuery = useQuery({ queryKey: ["oems"], queryFn: () => listOems() });
  const templatesQuery = useQuery({
    queryKey: ["email-templates", mode],
    queryFn: () => listEmailTemplates(mode),
  });

  const targets =
    mode === "lob"
      ? (lobsQuery.data ?? []).map((lob) => ({ id: lob.id, name: lob.name }))
      : (oemsQuery.data ?? []).map((oem) => ({ id: oem.id, name: oem.canonical_name }));

  const templates = templatesQuery.data ?? [];

  const candidatesQuery = useQuery({
    queryKey: ["candidates", mode, targetId],
    queryFn: () => listCandidates(mode, targetId),
    enabled: targetId !== "",
  });
  const candidates = candidatesQuery.data ?? [];

  // Switching mode invalidates the target, the template, and everything downstream.
  useEffect(() => {
    setTargetId("");
    setTemplateId("");
    setSelectedIds([]);
  }, [mode]);

  // Default to the mode's default template so the common case is one click.
  useEffect(() => {
    if (templateId === "" && templates.length > 0) {
      setTemplateId((templates.find((t) => t.is_default) ?? templates[0]).id);
    }
  }, [templates, templateId]);

  // Everything is pre-selected: the usual intent is "tell them about all of it".
  useEffect(() => {
    setSelectedIds(candidates.map((candidate) => candidate.id));
  }, [candidates]);

  const request = (): DigestRequest => ({
    mode,
    target_id: targetId,
    template_id: templateId,
    group_ids: selectedIds,
  });

  const preview = useMutation({
    mutationFn: () => previewDigest(request()),
    onSuccess: (data) => { setTo(data.to); setCc(data.cc); },
  });

  const send = useMutation({
    mutationFn: () =>
      sendDigest({ ...request(), to_override: to, cc_override: cc }),
    onSuccess: (batch) => {
      queryClient.invalidateQueries({ queryKey: ["notification-batches"] });
      setConfirmOpen(false);
      setSentMessage(
        `Sent "${batch.subject}" to ${batch.to_addresses.length} recipient(s)` +
          (batch.cc_addresses.length ? `, ${batch.cc_addresses.length} copied` : "") +
          `, covering ${batch.vulnerability_count} vulnerabilities.`
      );
    },
  });

  const ready = targetId !== "" && templateId !== "";
  const canSend = ready && selectedIds.length > 0 && to.length > 0;
  const errorOf = (m: { error: unknown }) =>
    (m.error as any)?.response?.data?.detail ?? (m.error as Error | null)?.message;

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Notification Center"
        description="Send a line of business, or a vendor, a digest of its unique vulnerabilities."
      />

      {sentMessage && (
        <Alert severity="success" onClose={() => setSentMessage(null)}>
          {sentMessage}
        </Alert>
      )}

      <Panel title="What to send">
        <Stack spacing={2}>
          <ToggleButtonGroup
            exclusive size="small" value={mode}
            onChange={(_, value) => value && setMode(value)}
          >
            <ToggleButton value="lob">By line of business</ToggleButton>
            <ToggleButton value="oem">By OEM</ToggleButton>
          </ToggleButtonGroup>

          <Stack direction={{ xs: "column", sm: "row" }} spacing={2}>
            <TextField
              select size="small" sx={{ flex: 1 }}
              label={mode === "lob" ? "Line of business" : "OEM"}
              value={targetId} onChange={(e) => setTargetId(e.target.value)}
            >
              {targets.map((target) => (
                <MenuItem key={target.id} value={target.id}>{target.name}</MenuItem>
              ))}
            </TextField>
            <TextField
              select size="small" sx={{ flex: 1 }} label="Template"
              value={templateId} onChange={(e) => setTemplateId(e.target.value)}
              helperText={
                templates.length === 0
                  ? "No template for this mode yet — create one first."
                  : undefined
              }
            >
              {templates.map((template) => (
                <MenuItem key={template.id} value={template.id}>
                  {template.name}{template.is_default ? " (default)" : ""}
                </MenuItem>
              ))}
            </TextField>
          </Stack>

          <Stack direction="row" spacing={2}>
            <Button
              variant="outlined"
              disabled={!ready || selectedIds.length === 0 || preview.isPending}
              onClick={() => preview.mutate()}
            >
              Resolve recipients and preview
            </Button>
          </Stack>
          {preview.isError && <Alert severity="error">{errorOf(preview)}</Alert>}
        </Stack>
      </Panel>

      <Panel
        title="Vulnerabilities"
        subtitle={`${selectedIds.length} of ${candidates.length} selected`}
      >
        <VulnSelectionTable
          candidates={candidates}
          selectedIds={selectedIds}
          onChange={setSelectedIds}
        />
      </Panel>

      {preview.data && (
        <>
          <Panel
            title="Recipients"
            subtitle="Resolved from the template's contact-type rules. Edit before sending — what you leave here is exactly who is mailed."
          >
            <Stack spacing={2}>
              <RecipientChips label="To" values={to} onChange={setTo} />
              <RecipientChips label="Cc" values={cc} onChange={setCc} />
            </Stack>
          </Panel>

          <Panel title="Preview" subtitle={preview.data.subject}>
            <Box
              sx={{
                border: `1px solid ${COLOR.outlineVariant}`,
                borderRadius: "4px",
                p: 2,
                bgcolor: COLOR.surfaceContainerLowest,
                overflowX: "auto",
              }}
              dangerouslySetInnerHTML={{ __html: preview.data.html }}
            />
            <Typography variant="caption" color="text.secondary" sx={{ mt: 1 }}>
              Rendered by the server from the saved template. Intro and outro were
              sanitized when the template was saved.
            </Typography>
          </Panel>

          <Stack direction="row" justifyContent="flex-end">
            <Button
              variant="contained"
              disabled={!canSend}
              onClick={() => setConfirmOpen(true)}
            >
              Send digest
            </Button>
          </Stack>
        </>
      )}

      <Dialog open={confirmOpen} onClose={() => setConfirmOpen(false)}>
        <DialogTitle>Send this digest?</DialogTitle>
        <DialogContent>
          <DialogContentText>
            {to.length} recipient(s) in To
            {cc.length > 0 ? ` and ${cc.length} copied` : ""}, covering{" "}
            {selectedIds.length} unique vulnerabilities. This sends real email and cannot
            be recalled.
          </DialogContentText>
          {send.isError && (
            <Alert severity="error" sx={{ mt: 2 }}>{errorOf(send)}</Alert>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setConfirmOpen(false)}>Cancel</Button>
          <Button
            variant="contained"
            disabled={send.isPending}
            onClick={() => send.mutate()}
          >
            Send
          </Button>
        </DialogActions>
      </Dialog>
    </Stack>
  );
}
```

The preview uses `dangerouslySetInnerHTML`, which is safe here specifically because the server sanitized `intro_html`/`outro_html` on write and HTML-escapes every data cell in `render_digest`. Do not point this at any HTML that has not been through both.

- [ ] **Step 4: Add the route**

```tsx
<Route path="/notifications" element={<NotificationCenterPage />} />
```

- [ ] **Step 5: Verify**

```bash
cd frontend && npm run build
```

Expected: clean.

Open `http://localhost:5173/notifications`. Pick LOB mode, a LOB with contacts, the template from Task 22. Click "Resolve recipients and preview" — To must list the LOB's contacts of the To types, and the preview must render the table with the columns you ticked. Uncheck some rows, re-preview, and confirm the count changes. **Do not click Send unless SMTP is configured and you intend to mail real people** — Task 24 covers verifying a send.

---

## Task 24: History, navigation, and final verification

**Files:**
- Create: `frontend/src/pages/NotificationHistoryPage.tsx`
- Modify: `frontend/src/App.tsx`, `frontend/src/components/layout/navConfig.ts`

**Interfaces:**
- Consumes: `listBatches`, `getBatch` (Task 18).
- Produces: `<NotificationHistoryPage />` and the finished navigation.

- [ ] **Step 1: Write the history page**

Create `frontend/src/pages/NotificationHistoryPage.tsx`:

```tsx
import { useState } from "react";
import {
  Alert, Box, Chip, Collapse, IconButton, MenuItem, Stack, Table, TableBody,
  TableCell, TableHead, TableRow, TextField, Typography,
} from "@mui/material";
import KeyboardArrowDownIcon from "@mui/icons-material/KeyboardArrowDown";
import KeyboardArrowUpIcon from "@mui/icons-material/KeyboardArrowUp";
import { useQuery } from "@tanstack/react-query";
import { PageHeader } from "../components/layout/PageHeader";
import { Panel, PanelEmptyState } from "../components/ui/Panel";
import { NotificationMode, getBatch, listBatches } from "../api/notifications";
import { COLOR } from "../theme/stitch";

function BatchDetail({ batchId }: { batchId: string }) {
  const detailQuery = useQuery({
    queryKey: ["notification-batches", batchId],
    queryFn: () => getBatch(batchId),
  });
  const detail = detailQuery.data;
  if (!detail) return null;

  return (
    <Stack spacing={2} sx={{ py: 2 }}>
      <Box>
        <Typography variant="body2" color="text.secondary">To</Typography>
        <Typography variant="body2">{detail.to_addresses.join(", ") || "—"}</Typography>
      </Box>
      <Box>
        <Typography variant="body2" color="text.secondary">Cc</Typography>
        <Typography variant="body2">{detail.cc_addresses.join(", ") || "—"}</Typography>
      </Box>
      {detail.error_message && (
        <Alert severity="error">{detail.error_message}</Alert>
      )}
      <Box>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
          Vulnerabilities included ({detail.items.length})
        </Typography>
        <Table size="small">
          <TableBody>
            {detail.items.map((item) => (
              <TableRow key={item.vulnerability_group_id}>
                <TableCell>{item.vulnerability_name}</TableCell>
                <TableCell>{item.lob}</TableCell>
                <TableCell>{item.max_severity}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Box>
      <Box>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
          As it was sent
        </Typography>
        <Box
          sx={{
            border: `1px solid ${COLOR.outlineVariant}`,
            borderRadius: "4px",
            p: 2,
            bgcolor: COLOR.surfaceContainerLowest,
            overflowX: "auto",
          }}
          dangerouslySetInnerHTML={{ __html: detail.body_html }}
        />
      </Box>
    </Stack>
  );
}

export function NotificationHistoryPage() {
  const [mode, setMode] = useState<NotificationMode | "">("");
  const [expanded, setExpanded] = useState<string | null>(null);

  const batchesQuery = useQuery({
    queryKey: ["notification-batches", mode],
    queryFn: () => listBatches(mode === "" ? {} : { mode }),
  });
  const batches = batchesQuery.data ?? [];

  return (
    <Stack spacing={3}>
      <PageHeader
        title="Sent digests"
        description="Every digest that left the platform, stored exactly as it was sent."
      />
      <Panel title="History">
        <TextField
          select size="small" label="Mode" sx={{ width: 220, mb: 2 }}
          value={mode}
          onChange={(e) => setMode(e.target.value as NotificationMode | "")}
        >
          <MenuItem value="">All</MenuItem>
          <MenuItem value="lob">By line of business</MenuItem>
          <MenuItem value="oem">By OEM</MenuItem>
        </TextField>

        {batches.length === 0 ? (
          <PanelEmptyState message="Nothing has been sent yet." />
        ) : (
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell sx={{ width: 48 }} />
                <TableCell>Sent</TableCell>
                <TableCell>Target</TableCell>
                <TableCell>Subject</TableCell>
                <TableCell align="right">Recipients</TableCell>
                <TableCell align="right">Vulns</TableCell>
                <TableCell>Status</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {batches.map((batch) => (
                <>
                  <TableRow key={batch.id} hover>
                    <TableCell>
                      <IconButton
                        size="small"
                        onClick={() =>
                          setExpanded(expanded === batch.id ? null : batch.id)
                        }
                      >
                        {expanded === batch.id ? (
                          <KeyboardArrowUpIcon fontSize="small" />
                        ) : (
                          <KeyboardArrowDownIcon fontSize="small" />
                        )}
                      </IconButton>
                    </TableCell>
                    <TableCell>{new Date(batch.sent_at).toLocaleString()}</TableCell>
                    <TableCell>{batch.target_name ?? "—"}</TableCell>
                    <TableCell>{batch.subject}</TableCell>
                    <TableCell align="right">
                      {batch.to_addresses.length + batch.cc_addresses.length}
                    </TableCell>
                    <TableCell align="right">{batch.vulnerability_count}</TableCell>
                    <TableCell>
                      <Chip
                        size="small"
                        label={batch.status}
                        color={batch.status === "sent" ? "default" : "error"}
                      />
                    </TableCell>
                  </TableRow>
                  <TableRow key={`${batch.id}-detail`}>
                    <TableCell colSpan={7} sx={{ py: 0, border: 0 }}>
                      <Collapse in={expanded === batch.id} unmountOnExit>
                        <BatchDetail batchId={batch.id} />
                      </Collapse>
                    </TableCell>
                  </TableRow>
                </>
              ))}
            </TableBody>
          </Table>
        )}
      </Panel>
    </Stack>
  );
}
```

Replace the `<>...</>` fragment wrapping each pair of rows with `<Fragment key={batch.id}>` imported from `react`, moving the key onto the fragment — React warns about keys on the inner elements of a fragment used in a map.

- [ ] **Step 2: Finish navigation**

In `frontend/src/components/layout/navConfig.ts`, extend `PRIMARY_NAV`:

```typescript
export const PRIMARY_NAV: NavItem[] = [
  { label: "Dashboard", path: "/" },
  { label: "Lines of Business", path: "/lobs" },
  { label: "Unique Vulnerabilities", path: "/vulnerabilities" },
  { label: "Notifications", path: "/notifications" },
  { label: "Contacts", path: "/contacts" },
];
```

`primaryNavValue` already resolves nested paths by prefix, so `/notifications/templates` highlights "Notifications" with no further change.

- [ ] **Step 3: Finish routes**

In `frontend/src/App.tsx`, confirm all four new routes sit inside the `AppShell` block:

```tsx
<Route path="/contacts" element={<SpocDirectoryPage />} />
<Route path="/notifications" element={<NotificationCenterPage />} />
<Route path="/notifications/templates" element={<EmailTemplatesPage />} />
<Route path="/notifications/history" element={<NotificationHistoryPage />} />
```

Add links between the three notification screens — a `Stack` of `Button component={RouterLink}` in each page's `PageHeader` `actions` — so Center, Templates, and History are reachable from one another without the URL bar.

- [ ] **Step 4: Full backend verification**

```bash
docker compose exec backend pytest -v
```

Expected: 168 passed.

- [ ] **Step 5: Full frontend verification**

```bash
cd frontend && npm run build
```

Expected: `tsc -b` clean, Vite build succeeds.

```bash
grep -rn "vulnerability-groups\|VulnerabilityGroupsPage\|notifyOwner" frontend/src/ || echo "clean"
```

Expected: `clean`.

- [ ] **Step 6: End-to-end walkthrough**

```bash
docker compose restart backend frontend
```

Work through the whole feature in the browser, in this order:

1. `/vulnerabilities` — no Status column, Solution Status offers three values, a change persists across reload.
2. `/contacts` → Unmapped OEMs — map one real vendor from your inventory.
3. `/contacts` → OEM contacts — that vendor is selectable with its alias chip; add a contact.
4. `/contacts` → LOB contacts — add a contact to a LOB that has vulnerabilities.
5. `/notifications/templates` — create a LOB template with To = that LOB contact's type, Cc = the OEM contact's type, and a few columns.
6. `/notifications` — LOB mode, that LOB, that template, preview. To lists the LOB contact; Cc lists the vendor contact only if that vendor appears in the selected rows.
7. Deselect every row whose OEM is that vendor, re-preview — Cc must now be empty. This is the check that Cc is derived from the selection, not the database.

- [ ] **Step 7: Verify a real send**

Only with SMTP configured and a recipient you control. Set a contact's email to your own address, then send from `/notifications`.

Confirm: the mail arrives, the table carries the columns you picked, the subject tokens resolved, and `/notifications/history` shows the batch with status `sent`, the right recipients, and the stored body.

Then verify the failure path without SMTP:

```bash
docker compose exec backend python -c "from app.config import settings; print(repr(settings.smtp_host))"
```

With `smtp_host` empty, a send attempt must return 400 before any batch row is written:

```bash
docker compose exec db psql -U vuln -d vuln_platform -c "SELECT count(*) FROM notification_batch"
```

The count must be unchanged from before the attempt.
