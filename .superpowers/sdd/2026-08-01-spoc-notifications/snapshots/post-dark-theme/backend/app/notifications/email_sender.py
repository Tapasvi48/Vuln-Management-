"""Sends manual owner-notification emails via stdlib smtplib. Deliberately outbound-only:
no inbound reply parsing or magic links - solution_status/status are updated manually in the
UI instead. See app/api/routes/vulnerability_groups.py.
"""

import smtplib
from email.message import EmailMessage

from app.config import settings


class EmailSendError(Exception):
    pass


def send_notification_email(*, to_address: str, subject: str, body: str) -> None:
    if not settings.smtp_host:
        raise EmailSendError("SMTP is not configured (smtp_host is empty)")

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = settings.smtp_from_address or settings.smtp_user or "noreply@localhost"
    message["To"] = to_address
    message.set_content(body)

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as client:
            if settings.smtp_use_tls:
                client.starttls()
            if settings.smtp_user:
                client.login(settings.smtp_user, settings.smtp_password)
            client.send_message(message)
    except (OSError, smtplib.SMTPException) as exc:
        raise EmailSendError(str(exc)) from exc
