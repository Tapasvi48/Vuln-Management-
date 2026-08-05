import uuid
from datetime import datetime, timedelta, timezone

from app.models.contact import Contact
from app.models.line_of_business import LineOfBusiness
from app.models.remediation import RemediationTicket, TicketStatusOption
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation import reminders as rem


def test_overdue_reminded(db, monkeypatch):
    lob = LineOfBusiness(name="Payments")
    db.add(lob)
    db.flush()
    v = VulnerabilityGroup(dedup_key="k", group_key=f"k::{uuid.uuid4()}", node_type="perimeter",
                           vulnerability_name="CVE-1", lob="Payments", max_severity="critical",
                           priority_bucket="critical", risk_score=90)
    db.add(v)
    db.add(TicketStatusOption(key="resolved", label="Resolved", maps_to_solution_status="resolved"))
    c = Contact(name="Al", email="al@vendor.com", lob_id=lob.id, scope_mode="lob", scope_lob_id=lob.id)
    db.add(c)
    db.flush()
    db.add(RemediationTicket(vulnerability_group_id=v.id, contact_id=c.id,
                             current_status_key="acknowledged",
                             first_sent_at=datetime.now(timezone.utc) - timedelta(days=10)))
    db.flush()
    calls = []
    monkeypatch.setattr(rem, "send_request", lambda db, ct, is_reminder=False: calls.append((ct.id, is_reminder)) or 1)
    assert rem.sweep_reminders(db) == 1 and calls == [(c.id, True)]
