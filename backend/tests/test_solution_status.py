import pytest

from app.models.solution_status import (
    RESOLVED,
    SOLUTION_AVAILABLE,
    SOLUTION_NOT_AVAILABLE,
    SOLUTION_STATUS_VALUES,
    collapse_solution_status,
)


def test_values():
    assert SOLUTION_STATUS_VALUES == (
        SOLUTION_AVAILABLE,
        SOLUTION_NOT_AVAILABLE,
        "awaiting_vendor",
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
