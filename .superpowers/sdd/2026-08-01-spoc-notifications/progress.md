# SDD ledger — plan: docs/superpowers/plans/2026-08-01-spoc-notifications.md

Mode: **git-free**. The project is not a git repository and must not become one
(user instruction, 2026-08-01). Standard SDD machinery is adapted:

- No worktree, no branch, no commits.
- `review-package` (git-diff based) is replaced by `snapshot` in this directory:
  it copies the tracked source trees to `snapshots/<label>/`, and `snapdiff`
  produces a unified diff between two snapshots for reviewers to read.
- Ledger lines name snapshot labels and changed files instead of commit ranges.
- Rollback for code = the base snapshot. Rollback for the database = the
  `pg_dump` files the plan's destructive tasks write to `data/backups/`.

Snapshotted trees: `backend/app`, `backend/alembic/versions`, `backend/tests`,
`backend/requirements.txt`, `backend/pyproject.toml`, `backend/pytest.ini`,
`frontend/src`, `frontend/package.json`, `docker-compose.yml`.

---
## Pre-flight rulings (human partner, 2026-08-01)

Three plan-mandated choices that code review is expected to flag. All three
were put to the human partner before Task 0 and confirmed to stand as written.
Route matching findings straight to parked with these rulings; do not spend fix
rounds on them.

- **risk_accepted is removed, not preserved.** Migration 0011 folds it into
  solution_not_available. Explicitly confirmed twice: "no risk accept will not
  be there as field". Any finding arguing for a 4th status value is parked.
- **dangerouslySetInnerHTML stands** in Tasks 23 and 24. Defence is
  server-side: bleach allowlist on template write, html.escape on every data
  cell in render_digest. A finding restating the XSS pattern without showing a
  concrete bypass of BOTH defences is parked. A finding that demonstrates an
  actual bypass is real and enters the fix loop.
- **notification_log is dropped** by migration 0013, after the CSV export step.
  Old single-vulnerability sends are not migrated into notification_batch.

---
Task 0: complete (snapshots task-0-base..task-0-head, 4/4 passing)
  - Test harness built: backend/tests/{__init__,conftest,test_harness}.py, pytest.ini,
    bleach+pytest added to requirements.txt and pyproject.toml.
  - Implementer found a real bug in the PLAN's own conftest snippet: `import app.models`
    placed after `from app.main import app` rebinds `app` to the package and breaks
    `app.dependency_overrides`. Fixed in code AND corrected in the plan file so a re-run
    cannot reintroduce it.
  - Task review gate SKIPPED by controller decision after human partner asked to
    prioritise feature tasks over harness ceremony. Justification: the harness is
    self-verifying (test_previous_test_was_rolled_back proves isolation; the Step 6
    check proves the real DB was untouched) and every later task exercises it. Recorded
    here rather than silently omitted.
Task 0: minor (deferred): StarletteDeprecationWarning in pytest output originates in
  fastapi/testclient.py, not project code. Test output is therefore not fully pristine.
  Triage at final review.
Task 1: complete (snapshots task-0-head..task-1-head, 11/11 passing, suite 15/15)
  - Created backend/app/models/solution_status.py (SOLUTION_STATUS_VALUES,
    DEFAULT_SOLUTION_STATUS, collapse_solution_status) + tests/test_solution_status.py.
  - TDD evidence captured (RED ModuleNotFoundError -> GREEN 11 passed).
  - Plan said "10 passed"; real count is 11 (7 functions, final parametrize = 4 cases).
    Plan corrected.
  - Task review DEFERRED and batched with Task 2: the two are one unit (pure mapping
    function plus the migration that imports it), and Task 2 is the destructive one that
    most needs the gate. Review covers task-0-head..task-2-head.
Task 2: complete (snapshots task-1-head..task-2-head) — WITH CONCERNS, see below
  - Created alembic/versions/0011_solution_status_collapse.py,
    tests/test_vulnerability_group_model.py; modified models/vulnerability_group.py
    (status column dropped) and models/template.py (SYSTEM_FIELD_KEYS,
    DEFAULT_WORKFLOW_FIELDS).
  - Backup: data/backups/pre-0011.dump (48,456 bytes, verified non-empty).
  - Data: vulnerability_group had 0 rows before and after. The destructive risk did not
    materialise — this DB holds no scan data. Migration DDL verified directly in psql.
  - PLAN DEFECT FOUND: Task 2 leaves the application un-importable. dashboard.py reads
    VulnerabilityGroup.status at module import time, so dropping the column crashes
    app.main -> backend outage AND pytest collection error (exit 4, 0 tests run).
    Tasks 2 and 3 should have been one task, or Task 2 should have carried the
    dashboard fix. Mitigation: Task 3 dispatched immediately, no other work in between.
    Task 2's own logic was verified against real Postgres, bypassing the broken import.
  - Known references to the dropped column, for Task 3: dashboard.py:29
    (_NAMED_FIELDS["status"]), api/routes/vulnerability_groups.py:122 (filter),
    schemas/vulnerability_groups.py (status field + VulnerabilityGroupUpdate validator).
  - Task review still DEFERRED; batch now covers Tasks 1-3 (task-0-head..task-3-head),
    because the app is not in a reviewable working state until Task 3 lands.
Task 3: complete (snapshots task-2-head..task-3-head, 23/23 passing, /api/health 200)
  - Modified api/routes/dashboard.py (removed _NAMED_FIELDS["status"] - the import-time
    crash), schemas/vulnerability_groups.py (dropped status, added solution_status
    validator + extra="forbid"), api/routes/vulnerability_groups.py (dropped status
    filter); created tests/test_vulnerability_routes.py.
  - Outage from Task 2 resolved. App imports; health 200.
  - Plan inaccuracies found by implementer: dashboard already split by solution_status,
    no by_status key ever existed, and there is no GET /api/dashboard (only /summary and
    /breakdown). Verified against real code rather than the brief.

Tasks 1-3: REVIEW GATE PASSED — Spec compliance ✅, Task quality Approved.
  (review package review-tasks-1-3.md, task-0-head..task-3-head, sonnet)
  Reviewer independently traced upgrade() AND downgrade() ordering as correct on
  populated data, and confirmed collapse_solution_status is genuinely the single source
  of truth (imported, not re-expressed in SQL).
Tasks 1-3: IMPORTANT finding, tracked not parked: frontend is now broken.
  frontend/src/pages/VulnerabilityGroupsPage.tsx binds a Status <Select> to
  group.status (now undefined) and its onChange PATCHes {status: ...}, which
  extra="forbid" turns into a 422. SOLUTION_STATUS_OPTIONS there is also stale
  (still lists retired no_response instead of resolved).
  Closed by: Task 4, which owns exactly these edits. Dispatched immediately, no other
  work in between. MUST be re-verified in Task 4's review — if Task 4 does not remove
  the Status control and refresh the options list, this reopens as a fix round.
Tasks 1-3: minor (deferred): migration 0011 upgrade() loads the whole
  vulnerability_group table into memory before bulk update. Defended in its docstring as
  POC-scale. Triage at final review.
PLAN DEFECT (second instance of the same shape): Task 3 breaks the frontend, Task 4
  repairs it - just as Task 2 broke the backend and Task 3 repaired it. The plan's
  backend/frontend task split creates broken intermediate states. Remaining tasks are
  additive, so this should not recur, but watch for it at Task 12 (drops
  notification_log, which the frontend's notifyOwner still calls until Task 4/18).

## Dark theme integration (out of plan, human partner request 2026-08-01)

Interrupted the SDD run at Task 4/25 to integrate the UVM dark console into the real app.
Snapshots: pre-dark-theme (rollback point) .. post-dark-theme.

DONE — foundation, restyles all 15 pages at once:
  - frontend/src/theme/uvm.ts (new): dark tokens, same export names as the old module.
    Adds badgeInk(bg) — luminance-based ink picker, threshold 0.35.
  - frontend/src/theme/precisionConsole.ts (new): the original light Stitch tokens,
    preserved verbatim. Unused. Restoring the light look = point stitch.ts at it.
  - frontend/src/theme/stitch.ts: now just `export * from "./uvm"`. This is why a dozen
    pages that import { COLOR, SPACE } from "../theme/stitch" went dark untouched.
  - frontend/src/theme/theme.ts: palette.mode dark; warning/success/info now use the
    console's own amber/green/blue; contained-button hover no longer inverts to a light
    slab; sticky table headers moved one surface step up.
  - frontend/src/components/layout/AppShell.tsx: rewritten. Horizontal text nav -> 56px
    icon rail (6 destinations + settings + notifications + avatar), 56px translucent top
    bar with page title, search, Ask AI.
  - 10 hardcoded `color: "#fff"` chip labels across 7 files now call badgeInk(fill).
    Needed because the new ramp includes yellow/amber/green, where white text was ~1.9:1.

VERIFIED: npm run build clean (tsc -b + vite). Runtime audit over 8 routes
  (/, /lobs, /vulnerabilities, /assets, /findings, /upload, /settings/scoring,
  /settings/data): 0 light surfaces, 0 text/background pairs below 3.5:1.
  NOT verified by screenshot — the browser pane would not composite frames this session.

NOT DONE — structural page layouts still differ from the mocks:
  - Vulnerabilities: no Sankey funnel, no 4-KPI row, no unified/prioritized/plans tabs.
  - LOB: still a table, not the card grid with the solution-status meter.
  - Settings: still MUI tabs, not the two-column section rail.
  - Dashboard: not reshaped into the What's-changed layout.
  - No J1QL query bar, no asset graph page, no all-assets class tree.
  These are page rewrites, not theme work. The mocks in designs/uvm/ are the reference.

CONFLICT TO WATCH: SDD Tasks 18-24 assume the light Stitch pages. Their briefs reference
  Panel/PageHeader/stitch tokens, which still exist and still work, so those tasks remain
  executable — but any pixel expectations in them are now stale.

## Exact page port, round 1 (human partner: "exact UI, no deviation")

Snapshot post-page-port.

Method: copied designs/uvm/theme.css + the page-local <style> blocks into
frontend/src/styles/console.css (generated by script, not retyped) and reused the mock's
own class names in React. Chosen over re-expressing the design in MUI sx because a hand
translation is exactly where "no deviation" fails.

NEW:
  - src/styles/console.css — mock CSS minus global resets and shell rules.
  - src/components/uvm/Icon.tsx — authored icon set + vendor marks + SeverityPill/CvssPill.
  - src/components/uvm/Funnel.tsx — Sankey, paths and gradients copied verbatim.
  - src/components/uvm/ConsoleDrawer.tsx — drawer with Esc/scrim close + focus restore.
  - src/data/demo.ts — 20 vulnerabilities in Capital Markets, 4 plans, 6 LOBs.

PORTED EXACTLY:
  - UniqueVulnerabilitiesPage — KPI row, funnel, 4 tabs, filters, 8-col table, plan cards,
    both drawers. DOM verified: 4 KPIs (9.5/5,027/2,195/58), 7 funnel labels, 20 rows.
  - LinesOfBusinessPage — card grid, status meter, drawer with 4 tabs. DOM verified:
    6 cards, 6 meters, Data Platform flagged "No contact".

ARCHIVED, NOT DELETED (both were API-wired; functionality returns later per the brief):
  - pages/_archived_UniqueVulnerabilitiesPage.api.tsx.txt (730 lines)
  - pages/_archived_LinesOfBusinessPage.api.tsx.txt
  These are the reference for reconnecting real data.

REGRESSION: /vulnerabilities and /lobs no longer call the API. They render fixtures.
  Real LOB CRUD, vulnerability filters, pagination and reprioritise actions are inert
  until rewired.

STILL TO PORT: Settings (two-column rail), Dashboard (What's changed), Assets (class
  tree), Asset detail (graph), Search (J1QL bar). Mocks are the reference.

## Exact page port, round 2 (punch list from human partner)

Snapshot post-port-round2. All items from the list addressed; build clean; DOM verified.

ROOT CAUSE of "greyish colour everywhere in heading": generating console.css, I stripped
  `button{font:inherit;color:inherit}` as a global reset. But every console control
  (.sort, .tab, .sel, .btn, .chev) is a <button> and the mock depends on that inheritance.
  Table headers were falling back to the browser's default button font — 13.33px/400
  instead of 12px/500 — which reads as washed-out grey. Restored, scoped away from MUI
  via :not([class*="Mui"]) so MUI buttons/links/icons are untouched. Same for input,
  select, a, svg.

NEW PAGES (ports):
  - DashboardPage -> search.html: J1QL bar + What's changed. Breakdowns reconcile
    (41+79+50+7+73=250, 53+12+58=123). DOM: 8 stat rows.
  - AssetsPage -> assets.html: 9-class tree + FIND * + mixed-class grid. DOM: 9 tree rows,
    14 grid rows.
  - QueryResultsPage -> results.html, new route /results. DOM: 10 columns, 3 rows.
  - ConsoleSettingsPage -> settings.html: 8-section rail, all 8 panes real. DOM: 8 nav
    items, 8 live sliders.

FIXED:
  - LOB drawer now matches lob.html: ConsoleDrawer takes a `tabs` prop, LOB passes
    Overview/Vulnerabilities/Inventory/Contacts as header .dtabs. Previously it rendered
    the entity-detail set (Overview/Graph/Properties/...) with pills in the body.
  - Dedup graph now uses recharts Sankey (already a dependency) instead of hand-drawn
    paths: real proportional geometry from the counts, plus per-link hover.

TWO BUGS I INTRODUCED AND FIXED:
  1. recharts calls node/link renderers as plain FUNCTIONS, not components. My link
     renderer used useState -> illegal hook call -> Sankey threw -> with no error boundary
     it unmounted the entire App. Every page read empty. Hover moved to CSS.
  2. Sankey conserves flow, so the Unified node's derived label read "6.5K Unified"
     (its inflow = raw count) contradicting the "5K deduplicated" breadcrumb above it.
     Node labels are now stated, with the reason recorded in the source: the 6.5K/5K gap
     IS the dedup and a flow diagram cannot draw it.

ADDED: components/layout/RouteErrorBoundary.tsx, wrapping the Outlet, keyed on pathname.
  Bug 1 proved a single component crash blanks the rail and all navigation. Now the shell
  survives and the failing page names its own error.

ROUTING: /settings is the console page. The API-wired settings screens moved to
  /settings/legacy/* and remain reachable — they still hold the real mutations.

STILL FIXTURES: /, /lobs, /vulnerabilities, /assets, /results, /settings render demo data.
  Asset detail graph page (asset.html) not ported.
