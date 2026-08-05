import uuid

import pytest

from app.models.contact import Contact
from app.models.remediation import RemediationTicket, TicketStatusOption
from app.models.solution_status import RESOLVED
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation.status import UnknownStatusOption, apply_status


def _seed(db):
    db.add_all([
        TicketStatusOption(key="acknowledged", label="Acknowledged", maps_to_solution_status=None),
        TicketStatusOption(key="resolved", label="Resolved", maps_to_solution_status="resolved")])
    db.flush()


def _ticket(db):
    v = VulnerabilityGroup(dedup_key="k", group_key=f"k::{uuid.uuid4()}", node_type="perimeter",
                           vulnerability_name="CVE-X", lob="Payments", max_severity="high",
                           solution_status="solution_not_available")
    db.add(v)
    c = Contact(name="Al", email="al@vendor.com")
    db.add(c)
    db.flush()
    t = RemediationTicket(vulnerability_group_id=v.id, contact_id=c.id)
    db.add(t)
    db.flush()
    return t, v


def test_resolved_sets_solution_status_and_resolved_at(db):
    _seed(db)
    t, v = _ticket(db)
    apply_status(db, t, "resolved", remark="patched", channel="email", applied_by="al@vendor.com")
    assert v.solution_status == RESOLVED and v.resolved_at is not None
    assert t.current_status_key == "resolved" and t.last_status_at is not None


def test_acknowledged_no_solution_change_resets_aging(db):
    _seed(db)
    t, v = _ticket(db)
    apply_status(db, t, "acknowledged", channel="email")
    assert v.solution_status == "solution_not_available" and t.last_status_at is not None


def test_unknown_raises(db):
    _seed(db)
    t, _ = _ticket(db)
    with pytest.raises(UnknownStatusOption):
        apply_status(db, t, "bogus", channel="email")
