# Task 4 Report: Rename to "Unique Vulnerabilities" and drop Status from the UI

## Summary

Both halves complete. Backend router prefix moved from `/api/vulnerability-groups` to
`/api/vulnerabilities` (module/model/table names unchanged). Frontend fully renamed
(`VulnerabilityGroup*` → `UniqueVulnerability*`), the Status `<Select>` and "Notify Owner"
action removed from the group detail dialog, the stale `SOLUTION_STATUS_OPTIONS` list fixed
to the three real values, the page renamed and moved, and nav/routing updated. Additionally
found and fixed several stale `status`/`no_response`/`risk_accepted` references outside the
brief's file list that were live 400/422 bugs or dead-value chart tokens (see "Extra scope"
below) — flagged per the instruction to touch other files only when grep proves they
reference something being renamed, and to say so.

## Before grep (frontend/src/)

```
grep -rn "vulnerability-groups\|VulnerabilityGroup\|notifyOwner" frontend/src/
```

Hits (abbreviated — full list was ~90 lines): `api/client.ts` (interfaces, functions, ~11
path occurrences), `App.tsx` (import + route), `components/tables/templateColumns.tsx`
(type + status branch), `pages/VulnerabilityGroupsPage.tsx` (everything), plus **three files
not in the brief's file list** that also imported the type/functions or used the dropped
`status` field:
- `pages/LobWorkspacePage.tsx` — imports `VulnerabilityGroup`/`listVulnerabilityGroups`,
  and had a live `{ key: "status", label: "Status", get: (g) => g.status... }` filter def
  in `useGroupTable`'s `filterDefs` (would render `undefined` since `status` no longer
  exists on the wire type).
- `pages/PrioritizationTestPage.tsx` — imports `VulnerabilityGroup`/`listVulnerabilityGroups`
  for its `GridColDef` typing and query.
- `pages/GroupingSettingsPage.tsx`, `pages/UploadScanPage.tsx` — only a `queryKey:
  ["vulnerability-groups"]` cache-invalidation string each (no type/status issue).

I also ran the broader instruction grep `\bstatus\b` across `frontend/src/` (see "Extra
scope" section) which surfaced additional dropped-`status` consumers in dashboard/chart
code that were not in the file list either but were confirmed-broken.

## After grep (frontend/src/)

```
grep -rn "vulnerability-groups\|VulnerabilityGroup\b\|notifyOwner\|no_response\|risk_accepted" frontend/src/
```

No matches (exit code 1).

## Backend — Half 1

- `backend/app/api/routes/vulnerability_groups.py:46` — changed
  `router = APIRouter(prefix="/api/vulnerability-groups", tags=["vulnerability-groups"])`
  to `router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])`.
  Module filename, `VulnerabilityGroup`/`VulnerabilityGroupInstance` model classes, and the
  `vulnerability_group` table are untouched.
- `backend/tests/test_vulnerability_routes.py` — every `/api/vulnerability-groups` replaced
  with `/api/vulnerabilities` (6 occurrences). The `VulnerabilityGroup` model import (line 4)
  was left as-is — that's the SQLAlchemy model name, not a URL.

## Frontend — Half 2

### `frontend/src/api/client.ts`
- `VulnerabilityGroup` → `UniqueVulnerability`; deleted its `status: string;` line, kept
  `solution_status: string;`.
- `VulnerabilityGroupDetail` → `UniqueVulnerabilityDetail`, `VulnerabilityGroupListResponse`
  → `UniqueVulnerabilityListResponse`, `VulnerabilityGroupFilters` →
  `UniqueVulnerabilityFilters` (deleted `status?: string`), `VulnerabilityGroupUpdate` →
  `UniqueVulnerabilityUpdate` (deleted `status?: string`, kept `solution_status?: string`).
- Functions renamed: `listVulnerabilityGroups` → `listUniqueVulnerabilities`,
  `getVulnerabilityGroup` → `getUniqueVulnerability`, `updateVulnerabilityGroup` →
  `updateUniqueVulnerability`.
- **Deleted `notifyOwner`** (its `Promise<NotificationLog>` return usage removed with it).
  Kept the `NotificationLog` interface and `last_notification` field on
  `UniqueVulnerabilityDetail` since the backend still returns that shape (the notify
  endpoint itself is removed in Task 12, not this one) — but there is no longer any UI call
  site.
- All `/api/vulnerability-groups` path strings (11 occurrences: list/get/patch, notify,
  reprioritize, reprioritize/status, reprioritize/stop, preview-priority,
  reprioritize-batch, rank-test-run, rank-test-run/status) → `/api/vulnerabilities`.
- `AssetDetail.vulnerability_groups: VulnerabilityGroup[]` → `vulnerability_groups:
  UniqueVulnerability[]`. Confirmed first via
  `grep -n "vulnerability_groups" backend/app/schemas/hosts.py` → backend still returns the
  key `vulnerability_groups`, so the wire key was left unchanged; only the element type
  changed.
- Added the exported constant:
  ```typescript
  export const SOLUTION_STATUS_OPTIONS = [
    { value: "solution_available", label: "Solution available" },
    { value: "solution_not_available", label: "Solution not available" },
    { value: "resolved", label: "Resolved" },
  ] as const;
  ```
- Updated one descriptive comment referencing the old term (`// Assets (hosts, reverse of
  vulnerability-groups...` → `...reverse of vulnerabilities...`).

### `frontend/src/components/tables/templateColumns.tsx`
- Import updated to `UniqueVulnerability` + `SOLUTION_STATUS_OPTIONS` from `client.ts`.
- **Removed the Status column entirely** — quoting what was deleted from
  `buildGroupColumns`:
  ```tsx
  } else if (field.field_key === "status") {
    columns.push({
      field: "status",
      headerName: field.label,
      group: GROUP_WORKFLOW,
      width: 140,
      valueGetter: (_v, row: VulnerabilityGroup) => row.status?.replace(/_/g, " "),
      ...plain(),
    });
  }
  ```
- Solution Status column now points at the shared option list:
  ```tsx
  } else if (field.field_key === "solution_status") {
    columns.push({
      field: "solution_status",
      headerName: field.label,
      group: GROUP_WORKFLOW,
      width: 170,
      type: "singleSelect",
      valueOptions: [...SOLUTION_STATUS_OPTIONS],
      renderCell: (p) => <SolutionStatusCell value={p.value} />,
    });
  }
  ```
  (`[...SOLUTION_STATUS_OPTIONS]` was needed because MUI's `valueOptions` wants a mutable
  array and the constant is `as const`/readonly — `tsc -b` caught this and it's fixed.)
- Doc comments referencing "status" as a workflow field updated to just "solution status".

### `frontend/src/pages/UniqueVulnerabilitiesPage.tsx` (renamed from `VulnerabilityGroupsPage.tsx`)
- File renamed with `mv`; exported component `VulnerabilityGroupsPage` →
  `UniqueVulnerabilitiesPage`.
- All imports/types/functions renamed to the new spellings.
- Removed the stale local constants entirely:
  ```typescript
  const STATUS_OPTIONS = ["open", "remediated", "risk_accepted"];
  const SOLUTION_STATUS_OPTIONS = ["solution_available", "solution_not_available", "no_response"];
  ```
  replaced by importing the real `SOLUTION_STATUS_OPTIONS` from `client.ts`.
- **Removed the Status `<Select>` control** — quoting what was deleted from
  `GroupDetailDialog`:
  ```tsx
  <FormControl fullWidth size="small">
    <InputLabel>Status</InputLabel>
    <Select
      label="Status"
      value={group.status}
      onChange={(e) => updateMutation.mutate({ status: e.target.value })}
    >
      {STATUS_OPTIONS.map((opt) => (
        <MenuItem key={opt} value={opt}>{opt.replace(/_/g, " ")}</MenuItem>
      ))}
    </Select>
  </FormControl>
  ```
  The remaining Solution Status `<Select>` now maps over `SOLUTION_STATUS_OPTIONS`
  (`{value, label}` objects) instead of the old flat string array, and `updateMutation`'s
  patch type narrowed from `{ status?: string; solution_status?: string }` to
  `{ solution_status: string }`.
- **Removed the "Notify Owner" action** — deleted `notifyMutation`, the `notifyOwner`
  import, the `snackbar` state, the `<Snackbar>` element, the "Last notified.../Notify
  Owner" button row, and the "No owner email configured" alert (all of it was scoped to the
  now-gone notify feature; the backend endpoint it called is removed in Task 12).
- `PageHeader` updated to the brief's exact copy, using the correct props (`title`,
  `description`, `actions` — not `subtitle`):
  ```tsx
  <PageHeader
    title="Unique Vulnerabilities"
    description="One row per distinct vulnerability after deduplication, scoped to a line of business."
    actions={...}
  />
  ```
  (previously title was "Vulnerabilities" with a dynamic `"N groups"` description).

### `frontend/src/App.tsx`
- `import { VulnerabilityGroupsPage } from "./pages/VulnerabilityGroupsPage"` →
  `import { UniqueVulnerabilitiesPage } from "./pages/UniqueVulnerabilitiesPage"`.
- `<Route path="/vulnerabilities" element={<VulnerabilityGroupsPage />} />` →
  `<Route path="/vulnerabilities" element={<UniqueVulnerabilitiesPage />} />` (URL
  unchanged, only the component).

### `frontend/src/components/layout/navConfig.ts`
- `{ label: "Vulnerabilities", path: "/vulnerabilities" }` → `{ label: "Unique
  Vulnerabilities", path: "/vulnerabilities" }`.

## Extra scope (files not in the brief's list, touched because grep proved a live reference)

**Type/function rename only (no behavior change):**
- `frontend/src/pages/LobWorkspacePage.tsx` — renamed `VulnerabilityGroup` →
  `UniqueVulnerability` and `listVulnerabilityGroups` → `listUniqueVulnerabilities`
  throughout (import, `SelectFilterDef<...>`, `DataTablePanel<...>`, etc.). Also **removed
  a dead `status` filter definition** that read the now-nonexistent `g.status` field:
  `{ key: "status", label: "Status", get: (g) => g.status?.replace(/_/g, " ") }` deleted
  from `useGroupTable`'s `filterDefs`. This is the same class of bug as the brief's URGENT
  CONTEXT, just in the LOB workspace's Deduplicated/Prioritized tabs instead of the main
  Vulnerabilities page.
- `frontend/src/pages/PrioritizationTestPage.tsx` — renamed `VulnerabilityGroup` →
  `UniqueVulnerability` and `listVulnerabilityGroups` → `listUniqueVulnerabilities`.
- `frontend/src/pages/GroupingSettingsPage.tsx`, `frontend/src/pages/UploadScanPage.tsx`,
  `frontend/src/pages/LobWorkspacePage.tsx` (again), `frontend/src/pages/PrioritizationTestPage.tsx`
  (again), `frontend/src/pages/UniqueVulnerabilitiesPage.tsx` — the TanStack Query cache key
  `"vulnerability-groups"` renamed to `"vulnerabilities"` everywhere it appeared (both the
  `useQuery` key and every matching `invalidateQueries` call), for consistency with the
  rename. These are internal cache keys only, not wire references, but leaving a
  half-renamed cache key around seemed worse than a trivial global replace.

**Fixed genuinely broken/stale "status" consumers found via the `\bstatus\b` sweep:**
Investigation showed the backend's dashboard breakdown endpoint (`backend/app/api/routes/dashboard.py`,
`_NAMED_FIELDS`) no longer accepts `status_dimension="status"` — it 400s — because Task 3's
migration (`0011_solution_status_collapse.py`) dropped the column and deleted the
`vuln_field_definition` row for `field_key='status'`. Three frontend spots still offered a
"Status" dimension option that would trigger that 400:
- `frontend/src/components/charts/chartTokens.ts` — removed `"status"` from the
  `StatusDimension` type, removed the now-dead `WORKFLOW_STATUS_ORDER` and
  `WORKFLOW_STATUS_TOKEN` constants and their `case "status":` branches in `statusColor`/
  `statusOrder`. Also fixed the stale `SOLUTION_STATUS_ORDER` array (`no_response` →
  `resolved`).
- `frontend/src/pages/DashboardPage.tsx` — removed `{ value: "status", label: "Workflow
  status" }` from `STATUS_DIMENSIONS` (the Dashboard's breakdown-dimension picker).
- `frontend/src/components/lob/LobBreakdown.tsx` — removed `{ value: "status", label:
  "Status" }` from its own `STATUS_DIMENSIONS` (the LOB workspace's breakdown-dimension
  picker, "Status shown" select).
- `frontend/src/theme/stitch.ts` and `frontend/src/theme/chartPalette.ts` — fixed
  `SOLUTION_STATUS_MARK`/`SOLUTION_STATUS_COLOR` keys (`no_response` → `resolved`), the
  same stale-value class of bug called out in the brief for `SOLUTION_STATUS_OPTIONS`, just
  in the chart/badge color tables instead of the page.

**Copy-only fixes** (text that factually claimed a `status` system field still exists):
- `frontend/src/pages/TemplateSettingsPage.tsx` — `PageHeader` description ("Node type, LOB,
  owner, status, and solution status are system fields...") and a code comment both dropped
  the word "status,".
- `frontend/src/pages/GroupingSettingsPage.tsx` — rebuild-confirmation dialog text ("Manual
  status and solution status edits...") → "Manual solution status edits...".

**Deliberately left untouched** (confirmed unrelated or harmless no-ops):
- `ScanImport.status`, `InventoryImport.status`, `ReprioritizeStatus.status`,
  `RankTestStatus.status`, `ApiKeyStatus`, `NotificationLog.status` — all unrelated status
  fields per the brief's explicit list.
- `has_conflicting_status` (dedup-collision flag) — untouched.
- `NON_GROUPABLE`/`EXCLUDED_FIELD_KEYS` sets in `DashboardPage.tsx`, `LobBreakdown.tsx`,
  `ColumnMappingForm.tsx` that still contain the string `"status"` — these are defensive
  exclusion sets; since no template field with that key exists anymore, the entries are
  inert no-ops, not bugs. Left alone to avoid unnecessary churn.

## Verification results

1. **Backend tests** — `docker compose exec backend pytest -v` → `23 passed, 1 warning`
   (`test_harness.py` x4, `test_solution_status.py` x11, `test_vulnerability_group_model.py`
   x3, `test_vulnerability_routes.py` x5).
2. **Old path** — `curl -s -o /dev/null -w "%{http_code}\n" "http://localhost:8000/api/vulnerability-groups?limit=1"` → `404`.
3. **New path** — `curl -s -o /dev/null -w "%{http_code}\n" "http://localhost:8000/api/vulnerabilities?limit=1"` → `200`.
4. **Frontend build** — `cd frontend && npm run build` → `tsc -b` clean, `vite build`
   succeeded (only the pre-existing "chunk larger than 500kB" advisory warning, unrelated to
   this change).
5. **Final grep** — `grep -rn "vulnerability-groups\|VulnerabilityGroup\b\|notifyOwner\|no_response\|risk_accepted" frontend/src/` → no matches.

### Browser end-to-end check

Restarted the frontend container, opened `http://localhost:5173/vulnerabilities` via the
Claude Browser tool:
- Nav reads "Unique Vulnerabilities"; page header shows the exact title/description from the
  brief.
- Toolbar filters are Severity / Priority / Solution status / Line of business — no Status
  filter.
- Table columns render with no Status column (confirmed via accessibility tree: Priority,
  Risk Score, Vulnerability Name, Severity, Node Type, OEM, Hosts, CVE, EPSS, Solution,
  Source).
- The dev DB was empty, so I inserted one throwaway row directly via `psql` (dedup_key
  `e2e-test-dk`) to exercise the full round trip, then deleted it afterward:
  - Opened the row's detail dialog: only a "Solution Status" control is present (no Status
    control, no Notify Owner button, no last-notified text, no "no owner email" alert).
  - The Solution Status dropdown listbox showed exactly three options: "Solution available",
    "Solution not available", "Resolved".
  - Changed it to "Resolved" — network log showed `PATCH
    http://localhost:8000/api/vulnerabilities/<id> → 200 OK` (not 422).
  - Reloaded the page — the grid's Solution column showed "RESOLVED", confirming
    persistence.
  - Cleaned up: `DELETE FROM vulnerability_group WHERE dedup_key = 'e2e-test-dk';`,
    confirmed `GET /api/vulnerabilities` back to `{"total":0,"items":[]}`.

## Files changed

**Backend:**
- `backend/app/api/routes/vulnerability_groups.py` (prefix/tag line only)
- `backend/tests/test_vulnerability_routes.py` (paths only)

**Frontend — in the brief's file list:**
- `frontend/src/api/client.ts`
- `frontend/src/components/tables/templateColumns.tsx`
- `frontend/src/components/layout/navConfig.ts`
- `frontend/src/App.tsx`
- `frontend/src/pages/VulnerabilityGroupsPage.tsx` → renamed to
  `frontend/src/pages/UniqueVulnerabilitiesPage.tsx`

**Frontend — outside the brief's file list, touched because grep proved a live reference
(see "Extra scope" above for why each was necessary):**
- `frontend/src/pages/LobWorkspacePage.tsx`
- `frontend/src/pages/PrioritizationTestPage.tsx`
- `frontend/src/pages/GroupingSettingsPage.tsx`
- `frontend/src/pages/UploadScanPage.tsx`
- `frontend/src/pages/DashboardPage.tsx`
- `frontend/src/pages/TemplateSettingsPage.tsx`
- `frontend/src/components/lob/LobBreakdown.tsx`
- `frontend/src/components/charts/chartTokens.ts`
- `frontend/src/theme/stitch.ts`
- `frontend/src/theme/chartPalette.ts`

No database table, model class, or wire key was renamed. No git operations performed (this
project is not a git repo, per constraints).

## Self-review

- **Completeness**: Status column (templateColumns.tsx), Status filter-def (LobWorkspacePage
  — found via grep, not in brief), and the Status `<Select>` control
  (UniqueVulnerabilitiesPage's detail dialog) are all gone. Stale
  `SOLUTION_STATUS_OPTIONS`/`SOLUTION_STATUS_ORDER`/`SOLUTION_STATUS_MARK`/
  `SOLUTION_STATUS_COLOR` all now read `resolved` instead of `no_response`. Page file and
  component both renamed. Nav label reads "Unique Vulnerabilities".
- **Quality**: PageHeader carries `description` (not `subtitle`) with the brief's exact text.
- **Discipline**: No unrelated `status` field touched (ScanImport, InventoryImport,
  ReprioritizeStatus, RankTestStatus, ApiKeyStatus, NotificationLog, has_conflicting_status
  all left alone). No table/model/wire-key renamed — `AssetDetail.vulnerability_groups`
  keeps its wire key, only the element type changed, confirmed against
  `backend/app/schemas/hosts.py` first.
- **Testing**: `npm run build` passes; backend tests pass (23); did a real browser
  round-trip against the running app (inserted/patched/reloaded/deleted a live row) rather
  than just trusting the build.

## Concerns

- I went beyond the brief's stated file list into `LobWorkspacePage.tsx`,
  `PrioritizationTestPage.tsx`, `DashboardPage.tsx`, `LobBreakdown.tsx`, `chartTokens.ts`,
  `stitch.ts`, `chartPalette.ts`, `TemplateSettingsPage.tsx`, `GroupingSettingsPage.tsx`, and
  `UploadScanPage.tsx`. Each was justified by a concrete grep hit or a confirmed
  backend-would-400/undefined-field bug (documented above), not speculative cleanup, but
  it's a wider footprint than the brief specified and worth a reviewer's attention.
  Everything backend-side stayed exactly within the two files the brief named.
- The dev database was empty when I started, so the "persists after reload" check in Step 10
  required manually inserting/deleting one throwaway row via `psql` rather than exercising an
  existing seeded row. No permanent data was left behind.
