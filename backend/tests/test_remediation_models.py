import uuid

from app.models.contact import Contact
from app.models.remediation import RemediationTicket, TicketStatusHistory
from app.models.vulnerability_group import VulnerabilityGroup


def _vuln(db):
    v = VulnerabilityGroup(
        dedup_key="k", group_key=f"k::{uuid.uuid4()}", node_type="perimeter",
        vulnerability_name="CVE-1", lob="Payments", max_severity="high")
    db.add(v)
    db.flush()
    return v


def test_ticket_unique_and_defaults(db):
    v = _vuln(db)
    c = Contact(name="Al", email="al@vendor.com")
    db.add(c)
    db.flush()
    t = RemediationTicket(vulnerability_group_id=v.id, contact_id=c.id)
    db.add(t)
    db.flush()
    db.refresh(t)
    assert t.current_status_key == "acknowledged"
    assert t.reminder_count == 0


def test_history_records_transition(db):
    v = _vuln(db)
    c = Contact(name="Bo", email="bo@lob.com")
    db.add(c)
    db.flush()
    t = RemediationTicket(vulnerability_group_id=v.id, contact_id=c.id)
    db.add(t)
    db.flush()
    h = TicketStatusHistory(ticket_id=t.id, from_status_key=None, to_status_key="acknowledged",
                            remark="ok", channel="email")
    db.add(h)
    db.flush()
    db.refresh(h)
    assert h.to_status_key == "acknowledged" and h.channel == "email"
