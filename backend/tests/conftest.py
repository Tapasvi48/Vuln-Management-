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

import app.models  # noqa: F401  - registers every mapper on Base.metadata

# Imported last: `import app.models` above binds the local name `app` to the
# `app` package module, so `app` (the FastAPI instance) must be (re)bound after it
# or app.dependency_overrides would silently target the package, not the instance.
from app.main import app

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


@pytest.fixture(autouse=True)
def _sandbox_background_threads(monkeypatch):
    """Sandbox upload/prioritize fire background threads that would otherwise open their own
    SessionLocal (pointed at a live DB) and hit the network in tests. No-op them so route tests
    stay deterministic and hermetic. Unit tests that exercise enrich/prioritize directly call
    the assess module functions (unaffected by these helpers)."""
    try:
        import app.api.routes.sandbox as _routes
    except Exception:  # pragma: no cover - routes always importable when app is
        return
    monkeypatch.setattr(_routes, "_run_enrich", lambda batch_id: None)
    monkeypatch.setattr(_routes, "_run_prioritize", lambda batch_id: None)
