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

