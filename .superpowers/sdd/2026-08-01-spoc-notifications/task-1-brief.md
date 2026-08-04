## Task 1: `collapse_solution_status()`

The migration and the API must agree on what the old two-field state maps to. Putting the mapping in one plain function lets the migration call it directly, so there is no SQL/Python duplication to drift.

**Files:**
- Create: `backend/app/models/solution_status.py`
- Test: `backend/tests/test_solution_status.py`

**Interfaces:**
- Produces: `SOLUTION_STATUS_VALUES: tuple[str, ...]`, constants `SOLUTION_AVAILABLE`, `SOLUTION_NOT_AVAILABLE`, `RESOLVED`, and `collapse_solution_status(status: str | None, solution_status: str | None) -> str`. Consumed by Task 2 (migration), Task 3 (schema validation).

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_solution_status.py`:

```python
import pytest

from app.models.solution_status import (
    RESOLVED,
    SOLUTION_AVAILABLE,
    SOLUTION_NOT_AVAILABLE,
    SOLUTION_STATUS_VALUES,
    collapse_solution_status,
)


def test_values_are_exactly_three():
    assert SOLUTION_STATUS_VALUES == (
        SOLUTION_AVAILABLE,
        SOLUTION_NOT_AVAILABLE,
        RESOLVED,
    )


def test_remediated_becomes_resolved():
    assert collapse_solution_status("remediated", "solution_available") == RESOLVED


def test_remediated_wins_over_any_solution_status():
    assert collapse_solution_status("remediated", "no_response") == RESOLVED


def test_no_response_becomes_not_available():
    assert collapse_solution_status("open", "no_response") == SOLUTION_NOT_AVAILABLE


def test_risk_accepted_becomes_not_available():
    assert collapse_solution_status("risk_accepted", "no_response") == SOLUTION_NOT_AVAILABLE


def test_solution_available_survives():
    assert collapse_solution_status("open", "solution_available") == SOLUTION_AVAILABLE


def test_already_resolved_survives():
    assert collapse_solution_status("open", "resolved") == RESOLVED


@pytest.mark.parametrize("junk", [None, "", "wat", "closed"])
def test_unknown_values_fall_back_to_not_available(junk):
    assert collapse_solution_status(junk, junk) == SOLUTION_NOT_AVAILABLE
```

- [ ] **Step 2: Run to verify it fails**

```bash
docker compose exec backend pytest tests/test_solution_status.py -v
```

Expected: collection error, `ModuleNotFoundError: No module named 'app.models.solution_status'`.

- [ ] **Step 3: Write the implementation**

Create `backend/app/models/solution_status.py`:

```python
"""The single status axis a unique vulnerability carries.

This replaces the old pair of fields (`status` = open|remediated|risk_accepted and
`solution_status` = solution_available|solution_not_available|no_response), which
overlapped and left users guessing which one meant "done".

`collapse_solution_status` is the one place the old-to-new mapping is written. Migration
0011 imports and calls it row by row rather than re-expressing the same rules in SQL - two
copies of this mapping would eventually disagree.

Note what is deliberately lost: "no fix exists" and "nobody replied yet" both land on
solution_not_available. Whether a SPOC was actually asked is answered by notification_batch
history, not by this field.
"""

SOLUTION_AVAILABLE = "solution_available"
SOLUTION_NOT_AVAILABLE = "solution_not_available"
RESOLVED = "resolved"

SOLUTION_STATUS_VALUES: tuple[str, ...] = (
    SOLUTION_AVAILABLE,
    SOLUTION_NOT_AVAILABLE,
    RESOLVED,
)

DEFAULT_SOLUTION_STATUS = SOLUTION_NOT_AVAILABLE

# Legacy vulnerability_group.status values, pre-0011.
_LEGACY_STATUS_REMEDIATED = "remediated"


def collapse_solution_status(status: str | None, solution_status: str | None) -> str:
    """Map a pre-0011 (status, solution_status) pair onto the single new value.

    `status='remediated'` wins outright: the work is done, whatever the owner last said
    about fix availability. Everything else keeps its solution_status when that value
    survived the collapse, and falls back to solution_not_available otherwise - which
    absorbs the retired `no_response` as well as any junk left by older code.
    """
    if status == _LEGACY_STATUS_REMEDIATED:
        return RESOLVED
    if solution_status in SOLUTION_STATUS_VALUES:
        return solution_status
    return DEFAULT_SOLUTION_STATUS
```

- [ ] **Step 4: Run to verify it passes**

```bash
docker compose exec backend pytest tests/test_solution_status.py -v
```

Expected: 10 passed.

- [ ] **Step 5: Verify**

Run the whole suite to confirm nothing regressed:

```bash
docker compose exec backend pytest -v
```

Expected: 14 passed.

---

