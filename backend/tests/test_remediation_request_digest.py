import uuid
from urllib.parse import parse_qs, urlparse

from app.models.contact import Contact
from app.models.line_of_business import LineOfBusiness
from app.models.remediation import RemediationTicket, TicketStatusOption
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation import request_digest as rd
from app.remediation.request_digest import build_status_mailto, render_request_html, send_request
from app.remediation.tokens import sign_ticket_token, verify_ticket_token


def test_mailto_encodes_token_and_status():
    tid = uuid.uuid4()
    token = sign_ticket_token(tid)
    url = build_status_mailto("vuln@corp", token, "resolved")
    p = urlparse(url)
    assert p.scheme == "mailto" and p.path == "vuln@corp"
    subject = parse_qs(p.query)["subject"][0]
    assert subject == f"STAT:{token}:resolved"
    assert verify_ticket_token(subject.split(":")[1]) == tid


def test_render_has_row_and_links():
    opts = [TicketStatusOption(key="resolved", label="Resolved", maps_to_solution_status="resolved")]
    v = VulnerabilityGroup(id=uuid.uuid4(), dedup_key="k", group_key="k::x", node_type="perimeter",
                           vulnerability_name="CVE-9", oem_vendor="Ivanti", lob="Payments",
                           max_severity="critical", priority_bucket="critical")
    t = RemediationTicket(id=uuid.uuid4(), vulnerability_group_id=v.id, contact_id=uuid.uuid4())
    c = Contact(name="Al", email="al@vendor.com")
    html = render_request_html(c, [(v, t)], opts)
    assert "CVE-9" in html and "mailto:" in html and "Resolved" in html


def test_send_skips_empty(db, monkeypatch):
    lob = LineOfBusiness(name="Payments")
    db.add(lob)
    db.flush()
    c = Contact(name="Al", email="al@vendor.com", lob_id=lob.id, scope_mode="lob", scope_lob_id=lob.id)
    db.add(c)
    db.flush()
    sent = {}
    monkeypatch.setattr(rd, "send_notification_email", lambda **kw: sent.update(kw))
    assert send_request(db, c) == 0 and sent == {}


def test_send_stamps_and_calls(db, monkeypatch):
    lob = LineOfBusiness(name="Payments")
    db.add(lob)
    db.flush()
    db.add(VulnerabilityGroup(dedup_key="k", group_key=f"k::{uuid.uuid4()}", node_type="perimeter",
                              vulnerability_name="CVE-1", oem_vendor="Ivanti", lob="Payments",
                              max_severity="high", priority_bucket="high", risk_score=50))
    db.add(TicketStatusOption(key="resolved", label="Resolved", maps_to_solution_status="resolved"))
    c = Contact(name="Al", email="al@vendor.com", lob_id=lob.id, scope_mode="lob", scope_lob_id=lob.id)
    db.add(c)
    db.flush()
    calls = []
    monkeypatch.setattr(rd, "send_notification_email", lambda **kw: calls.append(kw))
    monkeypatch.setattr(rd.settings, "remediation_reply_to", "vuln@corp")
    assert send_request(db, c) == 1
    assert calls and calls[0]["to_address"] == "al@vendor.com" and calls[0].get("html_body")
    assert all(t.first_sent_at is not None for t in db.query(RemediationTicket).filter(RemediationTicket.contact_id == c.id).all())
