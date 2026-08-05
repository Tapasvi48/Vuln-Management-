"""Turn one inbound reply into a status change or a review-queue entry. The subject token is
machine-readable; the body is a free remark. Status applies only when the token is valid AND
the sender matches the ticket's contact — email From is spoofable, so anything else is queued
for an analyst. Idempotent on message_id."""

import logging
import re
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.contact import Contact
from app.models.remediation import MailIngest, RemediationTicket
from app.remediation.ai_summary import summarize_reply
from app.remediation.mailbox import InboundMail
from app.remediation.status import UnknownStatusOption, apply_status
from app.remediation.tokens import verify_ticket_token

logger = logging.getLogger(__name__)
SUBJECT_RE = re.compile(r"STAT:([A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+):([a-z0-9_]+)")


def parse_subject(subject: str) -> tuple[str, str] | None:
    m = SUBJECT_RE.search(subject or "")
    return (m.group(1), m.group(2)) if m else None


def extract_remark(body: str) -> str | None:
    if not body:
        return None
    marker = body.find("Remark:")
    text = body[marker + len("Remark:"):] if marker != -1 else body
    text = re.split(r"\n\s*On .*wrote:", text)[0].strip()
    return text or None


def _record(db, mail, *, outcome, contact_id=None, ticket_id=None, status_key=None, summary=None) -> MailIngest:
    row = MailIngest(message_id=mail.message_id, from_address=mail.from_address,
                     matched_contact_id=contact_id, matched_ticket_id=ticket_id,
                     parsed_status_key=status_key, ai_summary=summary, outcome=outcome,
                     received_at=datetime.now(timezone.utc))
    db.add(row)
    db.flush()
    return row


def process_mail(db: Session, mail: InboundMail) -> MailIngest:
    existing = db.query(MailIngest).filter(MailIngest.message_id == mail.message_id).one_or_none()
    if existing is not None:
        return existing
    summary = summarize_reply(mail.body_text)
    parsed = parse_subject(mail.subject)
    if parsed is None:
        return _record(db, mail, outcome="unmatched", summary=summary)
    token, status_key = parsed
    ticket_id = verify_ticket_token(token)
    if ticket_id is None:
        return _record(db, mail, outcome="review_queue", status_key=status_key, summary=summary)
    ticket = db.get(RemediationTicket, ticket_id)
    if ticket is None:
        return _record(db, mail, outcome="review_queue", status_key=status_key, summary=summary)
    contact = db.get(Contact, ticket.contact_id)
    if contact is None or contact.email.strip().lower() != mail.from_address.strip().lower():
        return _record(db, mail, outcome="review_queue", contact_id=getattr(contact, "id", None),
                       ticket_id=ticket.id, status_key=status_key, summary=summary)
    try:
        apply_status(db, ticket, status_key, remark=extract_remark(mail.body_text),
                     channel="email", source_detail=mail.message_id, applied_by=mail.from_address)
    except UnknownStatusOption:
        return _record(db, mail, outcome="review_queue", contact_id=contact.id,
                       ticket_id=ticket.id, status_key=status_key, summary=summary)
    return _record(db, mail, outcome="applied", contact_id=contact.id,
                   ticket_id=ticket.id, status_key=status_key, summary=summary)


def run_ingest(db: Session, reader) -> list[MailIngest]:
    rows = []
    for mail in reader.fetch_unread():
        rows.append(process_mail(db, mail))
        reader.mark_processed(mail.message_id)
    db.commit()
    return rows
