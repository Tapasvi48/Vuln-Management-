import uuid

from app.models.contact import Contact
from app.models.remediation import MailIngest, RemediationTicket, TicketStatusOption
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation import ingest as ing
from app.remediation.ingest import extract_remark, parse_subject, process_mail
from app.remediation.mailbox import InboundMail
from app.remediation.tokens import sign_ticket_token


def _fx(db):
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
    db.flush()
    return c, t, v


def test_parse_subject():
    assert parse_subject("STAT:abc.def:resolved") == ("abc.def", "resolved")
    assert parse_subject("Re: STAT:abc.def:resolved") == ("abc.def", "resolved")
    assert parse_subject("nope") is None


def test_extract_remark():
    assert extract_remark("Remark: patched\n\nOn Mon x wrote:") == "patched"
    assert extract_remark("Remark:   ") is None


def test_valid_applies(db, monkeypatch):
    c, t, v = _fx(db)
    monkeypatch.setattr(ing, "summarize_reply", lambda b: "confirmed")
    tok = sign_ticket_token(t.id)
    row = process_mail(db, InboundMail("<m1>", "al@vendor.com", f"STAT:{tok}:resolved", "Remark: done"))
    assert row.outcome == "applied" and v.solution_status == "resolved" and row.ai_summary == "confirmed"


def test_sender_mismatch_queues(db, monkeypatch):
    c, t, v = _fx(db)
    monkeypatch.setattr(ing, "summarize_reply", lambda b: None)
    tok = sign_ticket_token(t.id)
    row = process_mail(db, InboundMail("<m2>", "evil@x.com", f"STAT:{tok}:resolved", "Remark: x"))
    assert row.outcome == "review_queue" and v.solution_status == "solution_not_available"


def test_duplicate_noop(db, monkeypatch):
    c, t, v = _fx(db)
    monkeypatch.setattr(ing, "summarize_reply", lambda b: None)
    tok = sign_ticket_token(t.id)
    m = InboundMail("<dup>", "al@vendor.com", f"STAT:{tok}:resolved", "Remark: x")
    process_mail(db, m)
    process_mail(db, m)
    assert db.query(MailIngest).filter(MailIngest.message_id == "<dup>").count() == 1


def test_no_token_unmatched(db, monkeypatch):
    _fx(db)
    monkeypatch.setattr(ing, "summarize_reply", lambda b: "hi")
    row = process_mail(db, InboundMail("<m3>", "al@vendor.com", "hello", "hi"))
    assert row.outcome == "unmatched"
