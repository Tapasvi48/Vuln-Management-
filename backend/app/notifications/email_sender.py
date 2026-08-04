"""Sends manual owner-notification emails via stdlib smtplib. Deliberately outbound-only:
no inbound reply parsing or magic links - solution_status/status are updated manually in the
UI instead. See app/api/routes/vulnerability_groups.py.
"""

import smtplib
from email.message import EmailMessage

from app.config import settings


class EmailSendError(Exception):
    pass


def send_notification_email(
    *,
    to_address: str | None = None,
    to_addresses: list[str] | None = None,
    subject: str,
    body: str,
    html_body: str | None = None,
    cc: list[str] | None = None,
) -> None:
    """Send one notification. When `html_body` is given the message is multipart: the plain
    `body` is the fallback every client must accept, and the HTML is the alternative richer
    clients render. Pass either a single `to_address` or a list via `to_addresses`; `cc`
    recipients are copied. All To and Cc addresses go into the envelope."""
    if not settings.smtp_host:
        raise EmailSendError("SMTP is not configured (smtp_host is empty)")

    tos = list(to_addresses) if to_addresses else ([to_address] if to_address else [])
    tos = [t for t in dict.fromkeys(tos) if t]  # de-duplicate, preserve order
    if not tos:
        raise EmailSendError("no recipient address given")

    cc = [c for c in dict.fromkeys(cc or []) if c and c not in tos]

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = settings.smtp_from_address or settings.smtp_user or "noreply@localhost"
    message["To"] = ", ".join(tos)
    if cc:
        message["Cc"] = ", ".join(cc)
    message.set_content(body)
    if html_body:
        message.add_alternative(html_body, subtype="html")

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as client:
            if settings.smtp_use_tls:
                client.starttls()
            if settings.smtp_user:
                client.login(settings.smtp_user, settings.smtp_password)
            client.send_message(message)
    except (OSError, smtplib.SMTPException) as exc:
        raise EmailSendError(str(exc)) from exc
