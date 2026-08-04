# Review package: task-0-base -> task-0-head

## Changed files
```
Files backend/pyproject.toml and backend/pyproject.toml differ
Files backend/pytest.ini and backend/pytest.ini differ
Files backend/requirements.txt and backend/requirements.txt differ
Files backend/tests/conftest.py and backend/tests/conftest.py differ
Files backend/tests/test_harness.py and backend/tests/test_harness.py differ
```

## Full diff (10 lines of context)
```diff
diff -ruN -U10 a/backend/pyproject.toml b/backend/pyproject.toml
--- a/backend/pyproject.toml	2026-08-01 01:19:16.379591300 +0530
+++ b/backend/pyproject.toml	2026-08-01 01:36:18.315199300 +0530
@@ -10,14 +10,18 @@
     "psycopg[binary]>=3.2",
     "pydantic>=2.9",
     "pydantic-settings>=2.5",
     "defusedxml>=0.7.1",
     "httpx>=0.27",
     "anthropic>=0.39",
     "tenacity>=9.0",
     "python-multipart>=0.0.12",
     "cpe>=1.3.1",
     "openpyxl>=3.1",
+    "bleach>=6.2",
 ]
 
+[project.optional-dependencies]
+dev = ["pytest>=8.3"]
+
 [tool.setuptools]
 packages = ["app"]
diff -ruN -U10 a/backend/pytest.ini b/backend/pytest.ini
--- a/backend/pytest.ini	1970-01-01 05:30:00.000000000 +0530
+++ b/backend/pytest.ini	2026-08-01 01:36:18.845565000 +0530
@@ -0,0 +1,6 @@
+[pytest]
+testpaths = tests
+python_files = test_*.py
+addopts = -q
+filterwarnings =
+    ignore::DeprecationWarning
diff -ruN -U10 a/backend/requirements.txt b/backend/requirements.txt
--- a/backend/requirements.txt	2026-08-01 01:19:15.823775600 +0530
+++ b/backend/requirements.txt	2026-08-01 01:36:17.757921600 +0530
@@ -5,10 +5,12 @@
 psycopg[binary]>=3.2
 pydantic>=2.9
 pydantic-settings>=2.5
 defusedxml>=0.7.1
 httpx>=0.27
 anthropic>=0.39
 tenacity>=9.0
 python-multipart>=0.0.12
 cpe>=1.3.1
 openpyxl>=3.1
+bleach>=6.2
+pytest>=8.3
diff -ruN -U10 a/backend/tests/conftest.py b/backend/tests/conftest.py
--- a/backend/tests/conftest.py	1970-01-01 05:30:00.000000000 +0530
+++ b/backend/tests/conftest.py	2026-08-01 01:36:17.208193300 +0530
@@ -0,0 +1,79 @@
+"""Test fixtures. Tests run inside the backend container against a separate
+`vuln_platform_test` database on the same Postgres service - sqlite is not an option
+because the schema uses ARRAY and JSONB throughout.
+
+Tables are built with Base.metadata.create_all, not Alembic: migrations are verified
+separately through the pure functions they call (see tests/test_solution_status.py).
+Each test runs inside a transaction that is rolled back, so tests never see each other.
+"""
+
+import os
+from collections.abc import Generator
+
+import psycopg
+import pytest
+from fastapi.testclient import TestClient
+from sqlalchemy import create_engine
+from sqlalchemy.orm import Session, sessionmaker
+
+from app.api.deps import get_db
+from app.config import settings
+from app.db.base import Base
+
+import app.models  # noqa: F401  - registers every mapper on Base.metadata
+
+# Imported last: `import app.models` above binds the local name `app` to the
+# `app` package module, so `app` (the FastAPI instance) must be (re)bound after it
+# or app.dependency_overrides would silently target the package, not the instance.
+from app.main import app
+
+TEST_DB_NAME = "vuln_platform_test"
+
+
+def _test_database_url() -> str:
+    base = settings.database_url.rsplit("/", 1)[0]
+    return f"{base}/{TEST_DB_NAME}"
+
+
+def _create_test_database() -> None:
+    """CREATE DATABASE cannot run inside a transaction, so use a raw autocommit
+    connection to the maintenance database."""
+    admin_dsn = settings.database_url.replace("postgresql+psycopg://", "postgresql://")
+    admin_dsn = admin_dsn.rsplit("/", 1)[0] + "/postgres"
+    with psycopg.connect(admin_dsn, autocommit=True) as conn:
+        exists = conn.execute(
+            "SELECT 1 FROM pg_database WHERE datname = %s", (TEST_DB_NAME,)
+        ).fetchone()
+        if not exists:
+            conn.execute(f'CREATE DATABASE "{TEST_DB_NAME}"')
+
+
+@pytest.fixture(scope="session")
+def engine():
+    _create_test_database()
+    eng = create_engine(_test_database_url(), pool_pre_ping=True)
+    Base.metadata.drop_all(eng)
+    Base.metadata.create_all(eng)
+    yield eng
+    eng.dispose()
+
+
+@pytest.fixture()
+def db(engine) -> Generator[Session, None, None]:
+    connection = engine.connect()
+    transaction = connection.begin()
+    session = sessionmaker(bind=connection, autoflush=False, autocommit=False)()
+    try:
+        yield session
+    finally:
+        session.close()
+        transaction.rollback()
+        connection.close()
+
+
+@pytest.fixture()
+def client(db: Session) -> Generator[TestClient, None, None]:
+    app.dependency_overrides[get_db] = lambda: db
+    with TestClient(app) as test_client:
+        yield test_client
+    app.dependency_overrides.clear()
diff -ruN -U10 a/backend/tests/test_harness.py b/backend/tests/test_harness.py
--- a/backend/tests/test_harness.py	1970-01-01 05:30:00.000000000 +0530
+++ b/backend/tests/test_harness.py	2026-08-01 01:36:17.215378100 +0530
@@ -0,0 +1,24 @@
+from sqlalchemy import text
+
+from app.models.line_of_business import LineOfBusiness
+
+
+def test_db_fixture_can_write_and_rolls_back(db):
+    db.add(LineOfBusiness(name="Harness LOB"))
+    db.flush()
+    assert db.query(LineOfBusiness).filter_by(name="Harness LOB").one_or_none() is not None
+
+
+def test_previous_test_was_rolled_back(db):
+    assert db.query(LineOfBusiness).filter_by(name="Harness LOB").one_or_none() is None
+
+
+def test_client_fixture_reaches_the_app(client):
+    response = client.get("/api/health")
+    assert response.status_code == 200
+    assert response.json() == {"status": "ok"}
+
+
+def test_engine_is_the_test_database(db):
+    name = db.execute(text("SELECT current_database()")).scalar_one()
+    assert name == "vuln_platform_test"
```
