# Task 1 Report: `collapse_solution_status()`

## Summary

Implemented the pure function module `backend/app/models/solution_status.py` that collapses the old two-field status model (`status` and `solution_status`) into a single three-value field. This module provides the single authoritative mapping that both the migration (Task 2) and API validation (Task 3) import and call, preventing SQL/Python duplication.

## TDD Evidence

### RED Phase (Failing Test)

Command:
```bash
docker compose exec backend pytest tests/test_solution_status.py -v
```

Output:
```
ERROR collecting tests/test_solution_status.py
ImportError while importing test module '/app/tests/test_solution_status.py'.
...
tests/test_solution_status.py:3: in <module>
    from app.models.solution_status import (
E   ModuleNotFoundError: No module named 'app.models.solution_status'
```

**Expected failure:** Module did not exist yet. ✓

### GREEN Phase (Passing Tests)

Command:
```bash
docker compose exec backend pytest tests/test_solution_status.py -v
```

Output:
```
======================== 11 passed, 1 warning in 0.17s =========================
```

All test cases passing:
- `test_values_are_exactly_three` — validates constant tuple
- `test_remediated_becomes_resolved` — remediated status wins over solution_available
- `test_remediated_wins_over_any_solution_status` — remediated status wins over no_response
- `test_no_response_becomes_not_available` — legacy no_response collapses to solution_not_available
- `test_risk_accepted_becomes_not_available` — retired risk_accepted collapses to solution_not_available
- `test_solution_available_survives` — valid solution_status preserved
- `test_already_resolved_survives` — legacy resolved value preserved
- `test_unknown_values_fall_back_to_not_available` — parametrized [None, "", "wat", "closed"] → all become solution_not_available (4 cases)

**Total: 11 test cases, all passing.** ✓

### Full Suite Verification

Command:
```bash
docker compose exec backend pytest -v
```

Output:
```
tests/test_harness.py ....                                               [ 26%]
tests/test_solution_status.py ...........                                [100%]
======================== 15 passed, 1 warning in 0.66s =========================
```

Pre-existing tests remain passing (4 in test_harness.py). No regressions. ✓

## Implementation Details

**File created:** `backend/app/models/solution_status.py`

**Exports:**
- `SOLUTION_AVAILABLE = "solution_available"`
- `SOLUTION_NOT_AVAILABLE = "solution_not_available"`
- `RESOLVED = "resolved"`
- `SOLUTION_STATUS_VALUES: tuple[str, ...] = (SOLUTION_AVAILABLE, SOLUTION_NOT_AVAILABLE, RESOLVED)`
- `collapse_solution_status(status: str | None, solution_status: str | None) -> str`

**Mapping logic:**
1. If `status == "remediated"` → return `RESOLVED` (legacy remediated always wins)
2. Else if `solution_status` is in the three valid values → return it unchanged (survives the collapse)
3. Else → return `SOLUTION_NOT_AVAILABLE` (absorbs no_response, risk_accepted, junk values)

**Module docstring:** Explains why the mapping lives here (used by migration 0011), what is deliberately lost (no_response and risk_accepted both → solution_not_available), and that notification_batch history answers whether a SPOC was asked, not this field.

## Self-Review Findings

| Item | Result |
|------|--------|
| All test cases from brief present | ✓ 8 test functions + 4 parametrized cases |
| Module docstring quality | ✓ Explains why, what is lost, and migration context |
| No scope creep | ✓ Only created what brief requested |
| Test output quality | ✓ Pristine except pre-existing fastapi warning |
| No modifications to other files | ✓ Only new files created |
| Implementation matches brief verbatim | ✓ Yes |
| Test file matches brief verbatim | ✓ Yes |

## Files Changed

**Created:**
- `backend/app/models/solution_status.py` (47 lines: docstring + 5 constants + function)
- `backend/tests/test_solution_status.py` (45 lines: imports + 8 test functions)

**Modified:** None

**Deleted:** None

## Concerns

None. Implementation follows TDD discipline, passes all test cases, introduces no regressions, and matches the brief specification exactly.

