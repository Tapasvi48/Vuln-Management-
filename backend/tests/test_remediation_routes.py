import uuid

from app.models.contact import Contact
from app.models.line_of_business import LineOfBusiness
from app.models.remediation import MailIngest, RemediationTicket, TicketStatusOption
from app.models.vulnerability_group import VulnerabilityGroup


def test_options_listed(client, db):
    db.add(TicketStatusOption(key="resolved", label="Resolved", maps_to_solution_status="resolved"))
    db.commit()
    assert any(o["key"] == "resolved" for o in client.get("/api/ticket-status-options").json())


def test_send_rejects_no_smtp(client, db, monkeypatch):
    from app.api.routes import remediation as rr
    monkeypatch.setattr(rr.settings, "remediation_channel", "email")
    monkeypatch.setattr(rr.settings, "smtp_host", "")
    c = Contact(name="Al", email="al@vendor.com")
    db.add(c)
    db.commit()
    assert client.post("/api/remediation/send", json={"contact_ids": [str(c.id)]}).status_code == 400


def test_review_apply(client, db):
    v = VulnerabilityGroup(dedup_key="k", group_key=f"k::{uuid.uuid4()}", node_type="perimeter",
                           vulnerability_name="CVE-1", lob="Payments", max_severity="high",
                           solution_status="solution_not_available")
    db.add(v)
    db.add(TicketStatusOption(key="resolved", label="Resolved", maps_to_solution_status="resolved"))
    c = Contact(name="Al", email="al@vendor.com")
    db.add(c)
    db.flush()
    t = RemediationTicket(vulnerability_group_id=v.id, contact_id=c.id)
    db.add(t)
    db.add(MailIngest(message_id="<r1>", from_address="al@vendor.com", outcome="review_queue",
                      matched_ticket_id=t.id, parsed_status_key="resolved"))
    db.commit()
    rid = db.query(MailIngest).filter(MailIngest.message_id == "<r1>").one().id
    r = client.post(f"/api/remediation/review-queue/{rid}/apply",
                    json={"ticket_id": str(t.id), "status_key": "resolved", "remark": "manual"})
    assert r.status_code == 200
    db.refresh(v)
    assert v.solution_status == "resolved"
