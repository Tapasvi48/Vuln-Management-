"""Per-contact remediation-request email: a scoped, ranked list where each vulnerability
renders its status options as mailto action-links whose subject encodes an HMAC ticket token
+ the chosen status key; the body is pre-seeded with `Remark:`. Distinct from
notifications/digest.py (the all-recipients template digest) because each row's links are
bound to one ticket. The reply is read back by the ingest job; nothing is hosted."""

from datetime import datetime, timezone
from html import escape
from urllib.parse import urlencode

from sqlalchemy.orm import Session

from app.config import settings
from app.models.contact import Contact
from app.models.remediation import RemediationTicket, TicketStatusOption
from app.models.vulnerability_group import VulnerabilityGroup
from app.notifications.email_sender import send_notification_email
from app.remediation.tickets import scoped_ranked_vulns, sync_tickets
from app.remediation.tokens import sign_ticket_token


def build_status_mailto(reply_to: str, token: str, option_key: str) -> str:
    return f"mailto:{reply_to}?{urlencode({'subject': f'STAT:{token}:{option_key}', 'body': 'Remark: '})}"


def _active_options(db: Session) -> list[TicketStatusOption]:
    return (db.query(TicketStatusOption).filter(TicketStatusOption.is_active.is_(True))
            .order_by(TicketStatusOption.sort_order.asc()).all())


def render_request_html(contact: Contact, pairs: list[tuple[VulnerabilityGroup, RemediationTicket]],
                        options: list[TicketStatusOption]) -> str:
    reply_to = settings.remediation_reply_to
    rows: list[str] = []
    for rank, (vuln, ticket) in enumerate(pairs, start=1):
        token = sign_ticket_token(ticket.id, settings.remediation_token_ttl_days)
        links = " &nbsp; ".join(
            f'<a href="{escape(build_status_mailto(reply_to, token, o.key))}">[ {escape(o.label)} ]</a>'
            for o in options)
        rows.append(
            f"<tr><td>#{rank}</td><td>{escape(vuln.vulnerability_name)}</td>"
            f"<td>{escape(vuln.node_type)}</td><td>{escape(vuln.oem_vendor or '')}</td>"
            f"<td>{escape((vuln.priority_bucket or '').title())}</td>"
            f"<td>{escape(ticket.current_status_key or '')}</td></tr>"
            f'<tr><td colspan="6" style="padding-bottom:12px">Set status: {links}</td></tr>')
    return (
        f"<p>Hello {escape(contact.name)}, you have {len(pairs)} open vulnerabilities, ranked "
        f"by priority. Click a status for each, add a remark in the reply body, and send.</p>"
        f'<table cellpadding="6" style="border-collapse:collapse;font-family:sans-serif">'
        f"<thead><tr><th>#</th><th>Vulnerability</th><th>Node type</th><th>OEM</th>"
        f"<th>Severity</th><th>Current status</th></tr></thead><tbody>{''.join(rows)}</tbody></table>")


def send_request(db: Session, contact: Contact, *, is_reminder: bool = False) -> int:
    scoped = scoped_ranked_vulns(db, contact)
    if not scoped:
        return 0
    tickets = {t.vulnerability_group_id: t for t in sync_tickets(db, contact)}
    pairs = [(v, tickets[v.id]) for v in scoped if v.id in tickets]
    html = render_request_html(contact, pairs, _active_options(db))
    subject = ("Reminder: " if is_reminder else "") + f"Open vulnerabilities — action needed ({len(pairs)})"
    send_notification_email(to_address=contact.email, subject=subject,
                            body="Open the HTML version to set status via the action links.", html_body=html)
    now = datetime.now(timezone.utc)
    for _, ticket in pairs:
        if ticket.first_sent_at is None:
            ticket.first_sent_at = now
        if is_reminder:
            ticket.reminder_count += 1
    db.flush()
    return len(pairs)
