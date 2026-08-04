# Task 3 Report: Remove `status` from the backend API

## 1. Outage fix and proof the app imports again

Root cause: `backend/app/api/routes/dashboard.py` line 29 built `_NAMED_FIELDS["status"] = VulnerabilityGroup.status` at module import time. `VulnerabilityGroup.status` no longer exists (Task 2 dropped the column from the model and DB), so `app.main` raised `AttributeError` on import, taking the whole app down (import-time crash -> ASGI app never built -> pytest collection also failed with exit code 4).

Fix: removed the `"status": VulnerabilityGroup.status` entry from `_NAMED_FIELDS` in `backend/app/api/routes/dashboard.py`. This was the only place in the codebase that referenced `VulnerabilityGroup.status` as a Python attribute.

Restart + health check after the fix:

```
$ docker compose restart backend
Container vuln-platform-backend-1 Restarting
Container vuln-platform-backend-1 Started

$ curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8000/api/health
200
$ curl -s http://localhost:8000/api/health
{"status":"ok"}
```

Outage resolved at this point, before any of the schema/route/dashboard cleanup below.

## 2. Fresh grep results

### Before any edits (`docker compose exec backend grep -rn "status" app/`, non-pycache hits only, filtered to the interesting ones)

- `app/api/routes/dashboard.py:29` - `"status": VulnerabilityGroup.status,` -> **the crash**, removed.
- `app/api/routes/dashboard.py:144` (docstring, old numbering) - "Vulnerability status split by a template field..." -> reworded to "Solution-status split by...".
- `app/api/routes/dashboard.py:147` (docstring, old numbering) - "...also status / priority_bucket / etc." -> "status /" removed since `status` is no longer a valid `status_dimension`.
- `app/api/routes/vulnerability_groups.py:105` - `status: str | None = None,` query param -> removed.
- `app/api/routes/vulnerability_groups.py:121-122` - `if status: query = query.filter(VulnerabilityGroup.status == status)` -> removed.
- `app/api/routes/vulnerability_groups.py:256` (docstring, old numbering) - "admin-set status/solution_status" -> "admin-set solution_status" (accuracy fix, `status` no longer exists to admin-set).
- `app/schemas/vulnerability_groups.py:6` - `STATUS_VALUES = {"open", "remediated", "risk_accepted"}` (dead legacy set, values match the confirmed-gone status axis including `risk_accepted`) -> removed.
- `app/schemas/vulnerability_groups.py:7` - local `SOLUTION_STATUS_VALUES = {"solution_available", "solution_not_available", "no_response"}` (stale - still had the retired `no_response` value instead of `resolved`) -> replaced with `from app.models.solution_status import SOLUTION_STATUS_VALUES`.
- `app/schemas/vulnerability_groups.py:41` - `status: str` field on `VulnerabilityGroupOut` -> removed.
- `app/schemas/vulnerability_groups.py:128` - `status: str | None = None` field on `VulnerabilityGroupUpdate` -> removed.
- `app/schemas/vulnerability_groups.py:131-136` - `_validate_status` validator against the dead `STATUS_VALUES` -> removed.

### Explicitly NOT touched (legitimate, unrelated `status` fields, verified by reading each file)

- `app/schemas/vulnerability_groups.py:77` (now line 75) - `NotificationLogOut.status` (mirrors `NotificationLog.status` model column, `sent|failed`).
- `app/schemas/vulnerability_groups.py:88` (now line 86) - `ReprioritizeStatus.status` (in-memory job-progress field, `idle|running|complete|failed`, not a DB column).
- `app/models/inventory_import.py:34`, `app/models/scan_import.py:28`, `app/models/notification_log.py:30` - untouched model columns.
- `app/api/routes/inventory.py`, `app/api/routes/scans.py`, `app/ingestion/*.py` - all `.status = "..."` writes are `InventoryRecord`/`ScanImport` lifecycle fields, untouched.
- All `HTTPException(status_code=...)`, `resp.status_code`, `get("status") == "running"` (reprioritize/test-run progress dicts in `app/settings_store.py`) - unrelated, untouched.

### After all edits (`docker compose exec backend grep -rn "VulnerabilityGroup.status\|by_status" app/`, non-pycache)

No hits. Clean.

## 3. TDD evidence

### RED - `docker compose exec backend pytest tests/test_vulnerability_routes.py -v` (test file written per brief, before schema/route edits, but after the import-time fix so the app could even boot)

```
tests/test_vulnerability_routes.py FFF.F                                 [100%]

FAILED tests/test_vulnerability_routes.py::test_list_does_not_expose_status
  pydantic_core._pydantic_core.ValidationError: 1 validation error for VulnerabilityGroupOut
  status
    Field required [type=missing, ...]

FAILED tests/test_vulnerability_routes.py::test_filter_by_solution_status
  (same ValidationError - list endpoint 500s before filtering can be asserted)

FAILED tests/test_vulnerability_routes.py::test_patch_solution_status
  assert 422 == 200   (old STATUS_VALUES validator not the issue here - PATCH used SOLUTION_STATUS_VALUES containing "no_response" not "resolved", so RESOLVED failed validation)

PASSED tests/test_vulnerability_routes.py::test_patch_rejects_an_unknown_solution_status
  (already passed - the old schema had a solution_status validator too, just against the wrong value set)

FAILED tests/test_vulnerability_routes.py::test_patch_rejects_the_removed_status_field
  assert 200 == 422   (extra="forbid" was missing, so a stray "status" key was silently ignored)

4 failed, 1 passed, 1 warning in 2.26s
```

### GREEN - after the schema edits (Step 4) and route edits (Step 5)

```
$ docker compose exec backend pytest tests/test_vulnerability_routes.py -v
tests/test_vulnerability_routes.py .....                                 [100%]
5 passed, 1 warning in 0.55s
```

## 4. Dashboard change

- `_NAMED_FIELDS["status"]` removed (the crash fix). No replacement entry was added, since `status` is no longer a valid dimension to group/split by at all - the only surviving axis is `solution_status`.
- The `/breakdown` endpoint's per-template-field split (`get_breakdown`) already defaulted `status_dimension` to `"solution_status"` and `DashboardSummary.by_solution_status` already existed and was already wired to `VulnerabilityGroup.solution_status` in `get_dashboard_summary` - this part of the brief's Step 6 turned out to already be done (the brief's line numbers/description were written against an assumed pre-fix state; I verified the actual file before editing, per the task's instruction to work from a fresh grep rather than the possibly-incomplete list).
- Docstring on `get_breakdown` updated: "Vulnerability status split by a template field..." -> "Solution-status split by a template field...", and "also status / priority_bucket / etc." -> "also priority_bucket / etc." (the `status` option no longer exists in `_NAMED_FIELDS`).
- **No response key was renamed.** `grep -rn "by_status" app/` returned zero hits both before and after my edits - the schema and route code already used `by_solution_status` exclusively (`app/schemas/dashboard.py:28`, `app/api/routes/dashboard.py`). There was never a `by_status` key to rename in this codebase's current state.

**Frontend-visible response keys: unchanged.** `DashboardSummary.by_solution_status`, `VulnerabilityGroupOut` (minus `status`, plus already-present `solution_status`), and `DashboardBreakdown` schemas are otherwise identical in shape to before this task. The only visible change to any response body is that `"status"` no longer appears on vulnerability-group JSON objects (it was never valid data anyway, being backed by a dropped DB column - Task 2 already broke it, Task 3 just makes the schema stop lying about it being present).

## 5. Full-suite result

```
$ docker compose exec backend pytest -v
tests/test_harness.py ....                                               [ 17%]
tests/test_solution_status.py ...........                                [ 65%]
tests/test_vulnerability_group_model.py ...                              [ 78%]
tests/test_vulnerability_routes.py .....                                 [100%]

======================== 23 passed, 1 warning in 0.67s =========================
```

**Real count: 23 passed** (18 pre-existing + 5 new). The brief's Step 7 predicted "22 passed" and the outage-brief text predicted "roughly 20 (15 + 5)"; actual pre-existing count was 18 (`test_harness.py` 4 + `test_solution_status.py` 11 + `test_vulnerability_group_model.py` 3), so 18 + 5 = 23. The one warning is the pre-existing, already-logged `StarletteDeprecationWarning` from `fastapi/testclient.py`, per the task instructions - ignored.

## 6. Live-API verification

```
$ docker compose restart backend && sleep 5
Container vuln-platform-backend-1 Restarting
Container vuln-platform-backend-1 Started

$ curl -s "http://localhost:8000/api/vulnerability-groups?limit=1"
{"total":0,"items":[]}
```

The dev database (`vuln_platform`, not the test DB) had zero `vulnerability_group` rows, so the brief's literal Step 8 command couldn't demonstrate the shape of an item. Verified `vulnerability_group` has no `status` column at the DB level too:

```
$ docker compose exec db psql -U vuln -d vuln_platform -c "\d vulnerability_group"
(status column absent from the live table - confirms Task 2's migration is applied here, not just in the test DB)
```

To actually exercise the response shape, I inserted one throwaway row directly via SQL, hit the live endpoint, then deleted it:

```
$ docker compose exec db psql -U vuln -d vuln_platform -c "INSERT INTO vulnerability_group (id, dedup_key, group_key, node_type, vulnerability_name, lob, max_severity) VALUES (gen_random_uuid(), 'task3-verify-dk', 'task3-verify-dk::Banking', 'router', 'Task3 Verify CVE', 'Banking', 'critical');"
INSERT 0 1

$ curl -s "http://localhost:8000/api/vulnerability-groups?limit=1"
{"total":1,"items":[{"id":"275a7a40-...","dedup_key":"task3-verify-dk", ... ,"tags":[],"solution_status":"solution_not_available","custom_fields":{}, ... }]}
```

Confirmed: `solution_status` present, no `"status"` key anywhere in the item. Cleaned up immediately after:

```
$ docker compose exec db psql -U vuln -d vuln_platform -c "DELETE FROM vulnerability_group WHERE dedup_key = 'task3-verify-dk';"
DELETE 1

$ curl -s "http://localhost:8000/api/vulnerability-groups?limit=1"
{"total":0,"items":[]}
```

Dashboard: the brief's exact `GET /api/dashboard` 404s - that path has never had a route; the router is mounted at `/api/dashboard` with sub-routes `/summary` and `/breakdown` only (pre-existing structure, unrelated to this task). Verified both actual sub-routes instead:

```
$ curl -s "http://localhost:8000/api/dashboard/summary" -o /dev/null -w "%{http_code}\n"
200
$ curl -s "http://localhost:8000/api/dashboard/breakdown?group_by=owner" -o /dev/null -w "%{http_code}\n"
200
```

Final health re-check: `curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8000/api/health` -> `200`.

## 7. Files changed

- `backend/app/api/routes/dashboard.py` - removed `"status": VulnerabilityGroup.status` from `_NAMED_FIELDS` (the outage fix); reworded the `get_breakdown` docstring to say "Solution-status" instead of "Vulnerability status" and dropped the now-invalid "status /" option mention.
- `backend/app/schemas/vulnerability_groups.py` - removed dead `STATUS_VALUES` constant and the stale local `SOLUTION_STATUS_VALUES` (replaced with an import from `app.models.solution_status`); removed `status: str` from `VulnerabilityGroupOut`; rewrote `VulnerabilityGroupUpdate` to drop `status`, add `model_config = ConfigDict(extra="forbid")`, and validate `solution_status` against the imported `SOLUTION_STATUS_VALUES`.
- `backend/app/api/routes/vulnerability_groups.py` - removed the `status: str | None = None` query param and its `if status: query = query.filter(...)` block from `list_vulnerability_groups`; reworded one stale docstring phrase ("admin-set status/solution_status" -> "admin-set solution_status").
- `backend/tests/test_vulnerability_routes.py` - new file, written verbatim from the brief.

No other files were touched. `backend/app/schemas/dashboard.py` needed no change - it already used `by_solution_status` exclusively.

## 8. Self-review findings

- **Completeness:** `grep -rn "VulnerabilityGroup.status\|by_status" app/` (non-pycache) comes back with zero hits. The app imports (`/api/health` -> 200). All 5 brief tests pass, and the full suite passes (23/23).
- **Quality:** dashboard docstring now says "Solution-status split by a template field..." rather than "Vulnerability status split by...".
- **Discipline:** `ScanImport.status`, `InventoryImport.status`, and `NotificationLog.status` (and their schema mirrors `NotificationLogOut.status`, `InventoryImportOut`/`ScanImportOut` equivalents) were left untouched - confirmed by reading each file before and after. The API path was not renamed - `router = APIRouter(prefix="/api/vulnerability-groups", ...)` is unchanged.
- **Testing:** both 422 tests were checked against the pre-fix RED run to confirm they genuinely exercise rejection rather than being vacuously true: `test_patch_rejects_an_unknown_solution_status` already passed pre-fix (old validator happened to also reject "remediated", just against the wrong value set - `SOLUTION_STATUS_VALUES` before my fix was `{"solution_available","solution_not_available","no_response"}`, so "remediated" was invalid then too); post-fix it validates against the correct imported tuple `(solution_available, solution_not_available, resolved)`, still rejecting "remediated" and now for the right reason. `test_patch_rejects_the_removed_status_field` failed pre-fix with `200` (the stray `status` key was silently accepted/ignored) and passes post-fix at `422` only because of the newly-added `extra="forbid"` - genuine proof.

## 9. Concerns

- The brief's assumed line numbers, "22 passed" prediction, and the literal `GET /api/dashboard` verification command did not match the actual repository state (dashboard aggregation already used `solution_status`/`by_solution_status`; test count was 23 not 22; there is no route at the bare `/api/dashboard` path). None of this affected correctness - I verified everything against the real files and reality rather than the brief's literal text, per the task's own instruction to "work from reality." Flagging in case Task 4 or a reviewer expects the brief's exact numbers.
- The live dev database (`vuln_platform`) currently has zero rows in `vulnerability_group` (POC/pre-seed state) - not something this task changed, just noting it since the brief's Step 8 curl produces an unhelpful empty result without data. I verified the response shape by inserting and then removing one throwaway row.
