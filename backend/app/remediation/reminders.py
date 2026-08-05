"""Periodic sweep: any contact holding at least one overdue ticket gets the request resent as
a reminder (reminder_count advances via send_request). One bad contact never stops the sweep."""

import logging
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.contact import Contact
from app.models.remediation import RemediationTicket
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation.aging import is_overdue
from app.remediation.request_digest import send_request

logger = logging.getLogger(__name__)


def sweep_reminders(db: Session, now: datetime | None = None) -> int:
    now = now or datetime.now(timezone.utc)
    reminded = 0
    for contact in db.query(Contact).all():
        tickets = db.query(RemediationTicket).filter(RemediationTicket.contact_id == contact.id).all()
        overdue = False
        for ticket in tickets:
            vuln = db.get(VulnerabilityGroup, ticket.vulnerability_group_id)
            if vuln is not None and is_overdue(ticket, vuln, now):
                overdue = True
                break
        if overdue:
            try:
                send_request(db, contact, is_reminder=True)
                reminded += 1
            except Exception as exc:  # noqa: BLE001
                logger.warning("Reminder to %s failed: %s", contact.email, exc)
    db.commit()
    return reminded
