"""Aging clock and SLA thresholds. Age runs from the last status update, else first send.
Thresholds are per priority_bucket. A ticket in the terminal `resolved` state never ages."""

from datetime import datetime

from app.models.remediation import RemediationTicket
from app.models.vulnerability_group import VulnerabilityGroup

SLA_THRESHOLD_DAYS: dict[str, int] = {"critical": 3, "high": 7, "medium": 14, "low": 30}
_TERMINAL = {"resolved"}


def ticket_age_days(ticket: RemediationTicket, now: datetime) -> float | None:
    anchor = ticket.last_status_at or ticket.first_sent_at
    return None if anchor is None else (now - anchor).total_seconds() / 86400.0


def is_overdue(ticket: RemediationTicket, vuln: VulnerabilityGroup, now: datetime) -> bool:
    if ticket.current_status_key in _TERMINAL:
        return False
    age = ticket_age_days(ticket, now)
    if age is None:
        return False
    return age > SLA_THRESHOLD_DAYS.get(vuln.priority_bucket or "low", 30)
