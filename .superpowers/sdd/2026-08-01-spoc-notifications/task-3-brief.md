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

