# Task 0: Test harness — Report

## What was implemented

Followed the brief (`task-0-brief.md`) exactly, Steps 1-6.

1. **Dependencies** — appended `bleach>=6.2` and `pytest>=8.3` to `backend/requirements.txt`;
   added `"bleach>=6.2"` to the `dependencies` list in `backend/pyproject.toml` and a new
   `[project.optional-dependencies]` table with `dev = ["pytest>=8.3"]`.
2. **Pytest config** — created `backend/pytest.ini` verbatim from the brief.
3. **Conftest** — created `backend/tests/__init__.py` (empty) and `backend/tests/conftest.py`
   with the `engine` (session-scoped, creates/rebuilds `vuln_platform_test`), `db`
   (transaction-per-test, rolled back), and `client` (`TestClient` with `get_db` overridden
   to the `db` fixture) fixtures.
4. **Harness smoke test** — created `backend/tests/test_harness.py` with the four tests from
   the brief verbatim.
5. Installed dependencies inside the running `backend` container and ran the suite.
6. Verified isolation against the real `vuln_platform` database.

## Bug found and fixed in the brief's own conftest code

Before verifying, I checked every symbol the brief's conftest imports against the actual
codebase (`app.api.deps.get_db` → re-exports `app.db.session.get_db`; `app.config.settings`;
`app.db.base.Base`; `app.main.app`; `app.models.line_of_business.LineOfBusiness`) — all
matched.

Running the brief's exact conftest as written produced 3 passed, 1 error:

```
ERROR at setup of test_client_fixture_reaches_the_app
AttributeError: module 'app' has no attribute 'dependency_overrides'
```

Cause: the brief orders the imports as

```python
from app.main import app
import app.models  # noqa: F401  - registers every mapper on Base.metadata
```

`import app.models` binds the local name `app` to the **`app` package module** (Python import
semantics for `import a.b` bind name `a`), which silently overwrites the FastAPI instance
previously bound by `from app.main import app`. By the time the `client` fixture runs,
`app` is the package, not the FastAPI app, so `app.dependency_overrides` doesn't exist.

This is a mechanical import-ordering bug in the snippet, not an architectural conflict, so I
fixed it in place rather than escalating: moved `import app.models` **before**
`from app.main import app`, so the FastAPI instance is bound last and wins. Added a two-line
comment explaining why the order matters. No fixture signatures, interfaces, or test bodies
were changed — only import order within `conftest.py`.

Final `backend/tests/conftest.py` import block:

```python
from app.api.deps import get_db
from app.config import settings
from app.db.base import Base

import app.models  # noqa: F401  - registers every mapper on Base.metadata

# Imported last: `import app.models` above binds the local name `app` to the
# `app` package module, so `app` (the FastAPI instance) must be (re)bound after it
# or app.dependency_overrides would silently target the package, not the instance.
from app.main import app
```

## Step 5: Install and run

```
$ docker compose exec backend pip install -r requirements.txt
...
Installing collected packages: webencodings, pygments, pluggy, packaging, iniconfig, bleach, pytest
Successfully installed bleach-6.4.0 iniconfig-2.3.0 packaging-26.2 pluggy-1.6.0 pygments-2.20.0 pytest-9.1.1 webencodings-0.5.1
```

```
$ docker compose exec backend pytest -v
============================= test session starts ==============================
platform linux -- Python 3.12.13, pytest-9.1.1, pluggy-1.6.0
rootdir: /app
configfile: pytest.ini
testpaths: tests
plugins: anyio-4.14.2
collected 4 items

tests/test_harness.py ....                                               [100%]

=============================== warnings summary ===============================
../usr/local/lib/python3.12/site-packages/fastapi/testclient.py:1
  /usr/local/lib/python3.12/site-packages/fastapi/testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient as TestClient  # noqa

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
========================= 4 passed, 1 warning in 0.44s =========================
```

4 passed, including `test_previous_test_was_rolled_back` (the rollback-wiring canary) and
`test_engine_is_the_test_database` (confirms tests never touch `vuln_platform`).

## Step 6: Isolation verification

```
$ docker compose exec db psql -U vuln -d vuln_platform -c "SELECT count(*) FROM line_of_business WHERE name = 'Harness LOB'"
 count
-------
     0
(1 row)
```

The real `vuln_platform` database has zero rows named "Harness LOB" — the write made by
`test_db_fixture_can_write_and_rolls_back` never escaped the test transaction/test database.

## Files changed

- Modified: `backend/requirements.txt` (added `bleach>=6.2`, `pytest>=8.3`)
- Modified: `backend/pyproject.toml` (added `bleach>=6.2` to `dependencies`; added
  `[project.optional-dependencies]` with `dev = ["pytest>=8.3"]`)
- Created: `backend/pytest.ini`
- Created: `backend/tests/__init__.py`
- Created: `backend/tests/conftest.py`
- Created: `backend/tests/test_harness.py`

No application code was modified. No git operations were performed (project is not a git
repository).

## Self-review findings

- **Completeness**: all 6 steps done; `bleach` and `pytest` present in both
  `requirements.txt` and `pyproject.toml` as specified.
- **Correctness bug found and fixed**: the import-order name collision described above,
  which would have broken the `client` fixture for every one of the 24 downstream tasks that
  use it. Fixed by reordering two import lines; no other change.
- **Quality**: the conftest's docstring is accurate — tables are indeed built via
  `Base.metadata.create_all` (not Alembic), and each test does run inside a transaction that
  is rolled back (verified directly by `test_previous_test_was_rolled_back`, which failed
  before the fix and passes after).
- **Discipline**: no fixtures, helpers, or test utilities were added beyond what the brief
  specifies. The only deviation from the brief's literal text is the import reorder
  (functionally required, not a feature addition) and its explanatory comment.
- **Minor note (not changed)**: the brief's conftest includes `import os`, which is unused
  in the fixture code. Kept verbatim per the instruction to treat the brief's code as exact
  requirements — later tasks may rely on the exact file shape, and it's harmless (no linter
  is wired into this task's verification).
- **Testing / noise**: `pytest -v` output is otherwise pristine except one warning —
  `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install
  httpx2 instead.` This is a `UserWarning` subclass, not a `DeprecationWarning`, so the
  brief's `filterwarnings = ignore::DeprecationWarning` does not (and per the brief's exact
  spec, is not meant to) suppress it. It originates from the installed starlette/httpx
  version pairing in the base image, is unrelated to the fixtures' correctness, and
  installing `httpx2` to silence it is outside this task's scope (not requested by the
  brief, would add a dependency). Flagging as a concern rather than silently adding
  suppression not asked for.

## Concerns

1. One non-blocking `StarletteDeprecationWarning` remains in test output (see above) — did
   not add a broader warning filter since the brief didn't ask for one and a blanket
   `ignore::UserWarning` would risk masking real warnings in later tasks.
2. The brief's conftest snippet as written (import order: `app.main` then `app.models`) is
   broken by a Python name-shadowing bug; I fixed the ordering. Worth double-checking this
   fix lands correctly if the brief document itself is ever reused/regenerated elsewhere in
   the plan.
