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

from app.api.deps import get_db
from app.config import settings
from app.db.base import Base
from app.main import app

import app.models  # noqa: F401  - registers every mapper on Base.metadata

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

