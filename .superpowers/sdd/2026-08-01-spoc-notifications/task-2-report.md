# Task 2 Report: Migration 0011 — collapse solution status

## Summary

Implemented migration 0011 exactly per the brief's verbatim code, updated the
`VulnerabilityGroup` and `VulnFieldDefinition`/template models, added the model-level
test file, backed up the database, ran the migration against the live DB, and verified
the schema/data outcome. The migration itself succeeded cleanly and the data reconciles.

**However**: the full test suite (and the live backend process) cannot currently start,
because `backend/app/api/routes/dashboard.py` — a file explicitly out of scope for this
task — reads `VulnerabilityGroup.status` as a class attribute at **module import time**.
Removing the column from the model makes that import raise `AttributeError`, which
cascades: `app.main` fails to import, `tests/conftest.py` fails to import `app.main`,
and the *entire* pytest session fails to collect (exit code 4, 0 tests run). The live
backend container is in the same crashed state after `docker compose restart backend`.
This is a real, confirmed blocker for Task 3, not a hypothetical — see "by_status /
status references for Task 3" below.

I verified my own model and migration changes are correct by testing them directly
against Postgres, bypassing the broken `app.main` import chain (see "Independent
verification" below), since the standard `pytest` harness cannot currently run at all
for reasons outside this task's scope.

## Step 1: Backup

```
docker compose exec db pg_dump -U vuln -d vuln_platform -F c -f /tmp/pre-0011.dump
docker compose cp db:/tmp/pre-0011.dump ./data/backups/pre-0011.dump
```

Note: on this Windows/Git-Bash environment, `docker compose exec` mangles bare `/tmp/...`
paths via MSYS path conversion (it turned `/tmp/pre-0011.dump` into a Windows path passed
into the Linux container, causing `pg_dump: error: could not open output file`). Fixed by
running with `MSYS_NO_PATHCONV=1` prefixed on both the `pg_dump` and `cp` commands.

- `data/backups/` did not exist; created it.
- Backup file: `C:\Users\b0330610\vuln-platform\data\backups\pre-0011.dump`
- Size: **48,456 bytes** (confirmed non-empty via `ls -la` before proceeding).

## Step 2: Pre-migration counts (verbatim)

```
$ docker compose exec db psql -U vuln -d vuln_platform -c "SELECT status, solution_status, count(*) FROM vulnerability_group GROUP BY 1,2 ORDER BY 1,2"
 status | solution_status | count
--------+-----------------+-------
(0 rows)
```

**Important finding**: `vulnerability_group` is currently **empty** (0 rows) on this
database, despite `host_asset` holding 138 rows (confirmed via `SELECT count(*) FROM
host_asset` → 138, and `normalized_finding` → 0). So although the backup step was
followed exactly as a non-negotiable safety net (and is now in place should this
observation be wrong), there was in fact no scan-derived `vulnerability_group` data to
lose in this specific table at migration time.

## Step 3-5: Migration + model + template edits

Created `backend/alembic/versions/0011_solution_status_collapse.py` using the brief's
exact code verbatim (upgrade: row-by-row `collapse_solution_status` call, alter_column
default, drop status column, delete `vuln_field_definition` status row, rewrite
`solution_status` options; downgrade: re-add status column+index, lossy resolved→
remediated backfill, restore old options row).

Edited `backend/app/models/vulnerability_group.py`:
- Added `from app.models.solution_status import DEFAULT_SOLUTION_STATUS`.
- Replaced the stale 5-line header comment (status/solution_status/priority_source) with
  the 4-line version pointing at `app/models/solution_status.py`.
- Replaced the two `status`/`solution_status` column lines with the single
  `solution_status` column defaulting to `DEFAULT_SOLUTION_STATUS`.

Edited `backend/app/models/template.py`:
- `SYSTEM_FIELD_KEYS` no longer includes `"status"`.
- `DEFAULT_WORKFLOW_FIELDS` drops the `("status", "Status", "select")` tuple.
- Also fixed the `VulnFieldDefinition` class docstring, which still said
  "node_type/lob/owner/status/solution_status are system fields" — this became
  factually wrong as a direct consequence of the `SYSTEM_FIELD_KEYS` change, and
  `template.py` is already in my edit scope, so I corrected it to
  "node_type/lob/owner/solution_status". This was not explicitly listed in the brief's
  line numbers (11, 61-66) — flagging it here in case that's considered out of the
  intended diff.

## Step 6: Model-level test

Created `backend/tests/test_vulnerability_group_model.py` verbatim per the brief (three
tests: column is gone via `inspect()`, `status` no longer in `SYSTEM_FIELD_KEYS`, new
group flushes to `SOLUTION_NOT_AVAILABLE`).

## Step 7: Ran the migration

```
docker compose exec db psql -U vuln -d postgres -c "DROP DATABASE IF EXISTS vuln_platform_test"
docker compose restart backend
```

The backend container's entrypoint runs `alembic upgrade head` on startup. Log excerpt:

```
backend-1  | INFO  [alembic.runtime.migration] Context impl PostgresqlImpl.
backend-1  | INFO  [alembic.runtime.migration] Will assume transactional DDL.
backend-1  | INFO  [alembic.runtime.migration] Running upgrade 0010 -> 0011, Collapse status + solution_status into one three-value field
```

The migration completed (DDL committed) before uvicorn attempted to boot and crashed on
import (see next section). Confirmed via explicit commands after restart:

```
$ docker compose exec backend alembic current
0011 (head)

$ docker compose exec backend alembic upgrade head
INFO  [alembic.runtime.migration] Context impl PostgresqlImpl.
INFO  [alembic.runtime.migration] Will assume transactional DDL.
(no further output - already at head, confirms idempotency)
```

## Step 8: Post-migration verification

```
$ docker compose exec db psql -U vuln -d vuln_platform -c "SELECT solution_status, count(*) FROM vulnerability_group GROUP BY 1 ORDER BY 1"
 solution_status | count
------------------+-------
(0 rows)
```

**Reconciliation**: pre-migration was `(0 rows)` and post-migration is `(0 rows)`. The
table was empty before and remains empty after — trivially reconciles. No `remediated`,
`no_response`, or `risk_accepted` rows existed to verify the mapping against on this
database instance, so the row-mapping logic itself is validated only by Task 1's 11
unit tests on `collapse_solution_status` (untouched, still present at
`backend/tests/test_solution_status.py`) plus my own direct-Postgres check below, not by
live production data on this box.

Column removal confirmed:

```
$ docker compose exec db psql -U vuln -d vuln_platform -c "\d vulnerability_group" | grep -c " status "
0
```

Also confirmed via full `\d vulnerability_group` output: no `status` column, no
`ix_vulnerability_group_status` index; `solution_status varchar(32) not null default
'solution_not_available'` present with its index intact.

`vuln_field_definition` rows:

```
$ docker compose exec db psql -U vuln -d vuln_platform -c "SELECT field_key, options FROM vuln_field_definition WHERE field_key IN ('status','solution_status')"
    field_key    |                           options
------------------+---------------------------------------------------------------
 solution_status | ["solution_available", "solution_not_available", "resolved"]
(1 row)
```

The `status` row is gone; `solution_status` options were rewritten to the new
three-value list. Correct.

## Step 9: Full suite — BLOCKED by an out-of-scope file

```
$ docker compose exec backend pytest -v
ImportError while loading conftest '/app/tests/conftest.py'.
tests/conftest.py:28: in <module>
    from app.main import app
app/main.py:8: in <module>
    from app.api.routes import (
app/api/routes/dashboard.py:29: in <module>
    "status": VulnerabilityGroup.status,
              ^^^^^^^^^^^^^^^^^^^^^^^^^
AttributeError: type object 'VulnerabilityGroup' has no attribute 'status'
Exit code 4
```

0 tests collected, 0 passed — not because of a defect in my changes, but because
`dashboard.py` line 29 builds a module-level dict (`_NAMED_FIELDS`) that references
`VulnerabilityGroup.status` as a class attribute at import time. `app/main.py` imports
`dashboard` unconditionally at line 8-22 (`from app.api.routes import (..., dashboard,
...)`), so any import of `app.main` — including the live backend process and
`tests/conftest.py`'s `client` fixture setup — now raises `AttributeError` before a
single test can run.

The live backend container is in the identical crashed state:

```
$ curl -s -m 5 http://localhost:8000/api/health
(no response - process crashed on import, confirmed in `docker compose logs backend`)
```

I did **not** touch `dashboard.py`, `vulnerability_groups.py`, or
`schemas/vulnerability_groups.py` — per my instructions, those are Task 3's files.

### Independent verification (bypassing the broken import chain)

Since pytest cannot run at all right now, I verified my own changes directly against
the real Postgres instance, importing only the model/config modules (not `app.main`):

```python
from sqlalchemy import inspect
from app.models.vulnerability_group import VulnerabilityGroup
from app.models.solution_status import SOLUTION_NOT_AVAILABLE, DEFAULT_SOLUTION_STATUS
from app.models.template import SYSTEM_FIELD_KEYS, DEFAULT_WORKFLOW_FIELDS
```
Output:
```
status in columns: False
solution_status in columns: True
status in SYSTEM_FIELD_KEYS: False
SYSTEM_FIELD_KEYS: {'node_type', 'solution_status', 'lob', 'owner'}
DEFAULT_WORKFLOW_FIELDS: [('lob', 'Line of Business', 'text'), ('owner', 'Owner', 'text'), ('solution_status', 'Solution Status', 'select')]
DEFAULT_SOLUTION_STATUS: solution_not_available
```

And, replicating exactly what `test_new_group_defaults_to_not_available` does (create a
scratch database with `Base.metadata.create_all`, add a `VulnerabilityGroup`, flush,
assert), against real Postgres (`vuln_platform_test_manual`, dropped afterward):

```
solution_status after flush: solution_not_available
PASS: model test logic verified against real postgres
```

This confirms `test_status_column_is_gone`, `test_status_is_no_longer_a_system_field`,
and `test_new_group_defaults_to_not_available` would all pass once the import chain is
unblocked — the logic is correct, only the harness is unable to load right now.

I could not run Task 1's `test_solution_status.py` (11 tests) through pytest for the
same collection-failure reason, but that file is untouched and does not depend on
`app.main`, so it is affected only by the same conftest.py collection failure, not by
any change I made.

## `by_status` / `status` references for Task 3

Grepped the whole repo (excluding node_modules) for `by_status`: only match is in
`docs/superpowers/plans/2026-08-01-spoc-notifications.md` (the plan doc itself, not
code). No `by_status` key exists in code today.

However, a broader grep for `.status` / `"status"` / `'status'` in `backend/app` turned
up real, unresolved references to the now-dropped column and field, all in files Task 3
owns:

- **`backend/app/api/routes/dashboard.py`** (blocking, confirmed above):
  - Line 29: `"status": VulnerabilityGroup.status` inside the module-level `_NAMED_FIELDS`
    dict (line 23-32) — used to let admins group/split dashboard breakdowns by the
    `status` column. This is the line that crashes the whole app on import.
  - Line 122-123: `conflicting_status=[...]` and a `status_dimension` default parameter
    — logic around "conflicting status" between duplicate groups presumably reads
    `.status` further in the function (line 130 area reads `status=g.status` — not
    grepped in full, worth Task 3 checking the whole `get_conflicts`/summary function).
  - Line 141-186: `status_dimension: str = "solution_status"` and validation against
    `_NAMED_FIELDS` — will work fine once `"status"` is removed from `_NAMED_FIELDS`,
    but any caller currently passing `status_dimension=status` will now 400.

- **`backend/app/api/routes/vulnerability_groups.py`** line 122:
  `query = query.filter(VulnerabilityGroup.status == status)` — a runtime (not
  import-time) `AttributeError` when this filter branch is hit, since it's inside a
  function body rather than at module scope.

- **`backend/app/schemas/vulnerability_groups.py`**:
  - Line 41: `status: str` field on the group read/response schema (alongside
    `solution_status: str` at line 42).
  - Line 77: a *different*, unrelated `status: str` on what looks like a notification
    log response schema (values like "sent"/"failed") — **not** the vulnerability group
    status axis; leave alone.
  - Line 88: `ReprioritizeStatus.status: str = "idle"` — also unrelated job-status field,
    not the vulnerability group axis; leave alone.
  - Lines 127-136: `VulnerabilityGroupUpdate.status: str | None` plus a
    `@field_validator("status")` checking `STATUS_VALUES` — an update/PATCH schema
    field that no longer has a backing column.

**Recommendation for Task 3**: the dashboard.py fix is not optional/cosmetic — until
`_NAMED_FIELDS` drops the `"status": VulnerabilityGroup.status` entry (or that line is
otherwise fixed), the backend does not start and the test suite cannot collect at all.
This should be prioritized as the very first fix in Task 3, ahead of any schema/route
polish, since right now every endpoint (not just dashboard's) is down.

## Files changed

- Created: `backend/alembic/versions/0011_solution_status_collapse.py`
- Created: `backend/tests/test_vulnerability_group_model.py`
- Modified: `backend/app/models/vulnerability_group.py`
- Modified: `backend/app/models/template.py` (including the docstring line noted above,
  slightly beyond the brief's literal line numbers but within the file's edit scope)
- Created: `data/backups/pre-0011.dump` (48,456 bytes) — not a source file, the required
  backup artifact.

No files outside this list were modified. No git operations were performed (project has
no `.git`; none was created).

## Self-review

- **Completeness**: migration has both `upgrade()` and `downgrade()` — yes, verbatim
  from the brief. `SYSTEM_FIELD_KEYS` and `DEFAULT_WORKFLOW_FIELDS` both updated — yes.
  `vuln_field_definition` rows handled (status deleted, solution_status options
  rewritten) — yes, confirmed via psql query above.
- **Quality**: migration docstring states downgrade is lossy and why ("resolved cannot
  be split back into 'remediated' versus 'was already resolved'... risk_accepted is
  gone for good") — yes, present verbatim.
- **Discipline**: only the four in-scope files were touched, plus the required backup
  artifact. I did not touch `dashboard.py`, `vulnerability_groups.py` (route or
  schema), or any other file, despite discovering they now reference a removed
  attribute — flagged for Task 3 above instead.
- **Testing**: `test_status_column_is_gone` asserts via `inspect(VulnerabilityGroup)`
  that `"status"` is absent and `"solution_status"` is present — not merely that the
  model imports. Verified this assertion holds against a real Postgres instance
  (see "Independent verification" above), since pytest itself cannot currently run.

## Concerns

1. **Full suite cannot run** (0/17, collection failure) due to `dashboard.py` importing
   `VulnerabilityGroup.status` at module scope. This is a hard blocker for the live
   backend too — not just tests. This is entirely in Task 3's file scope, but it means
   the platform is down until Task 3 lands its fix. Recommend flagging this urgently
   rather than treating it as routine cleanup.
2. **No real data existed to validate the mapping against** on this database
   (`vulnerability_group` had 0 rows both before and after). The migration's Python
   mapping logic is exercised by Task 1's unit tests and my own direct-Postgres flush
   test, but not by a live reconciliation against pre-existing `remediated` /
   `no_response` / `risk_accepted` rows, because none existed here. If another
   environment does have populated data, re-verify the counts there using the same
   Step 2 / Step 8 queries.
3. Minor scope note: I corrected one docstring line in `template.py` (the
   `VulnFieldDefinition` class docstring) that was not in the brief's literal line
   ranges but was directly falsified by my in-scope change.
