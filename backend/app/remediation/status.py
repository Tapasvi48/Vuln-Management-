"""Apply a dropdown status option to a ticket — the single place a contact reply or analyst
action changes state. Writes an audit row, advances the ticket, and (only when the option
maps onto the platform's solution_status axis) updates the vulnerability, setting resolved_at
exactly as the existing UI update path does so 'remediated recently' stays measurable."""

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.remediation import RemediationTicket, TicketStatusHistory, TicketStatusOption
from app.models.solution_status import RESOLVED
from app.models.vulnerability_group import VulnerabilityGroup


class UnknownStatusOption(ValueError):
    pass


def apply_status(db: Session, ticket: RemediationTicket, option_key: str, *,
                 remark: str | None = None, channel: str,
                 source_detail: str | None = None, applied_by: str | None = None) -> TicketStatusHistory:
    option = (db.query(TicketStatusOption)
              .filter(TicketStatusOption.key == option_key, TicketStatusOption.is_active.is_(True))
              .one_or_none())
    if option is None:
        raise UnknownStatusOption(option_key)

    history = TicketStatusHistory(
        ticket_id=ticket.id, from_status_key=ticket.current_status_key, to_status_key=option.key,
        remark=remark, channel=channel, source_detail=source_detail, applied_by=applied_by)
    db.add(history)

    ticket.current_status_key = option.key
    now = datetime.now(timezone.utc)
    if option.resets_aging:
        ticket.last_status_at = now

    if option.maps_to_solution_status:
        vuln = db.get(VulnerabilityGroup, ticket.vulnerability_group_id)
        if vuln is not None:
            vuln.solution_status = option.maps_to_solution_status
            vuln.resolved_at = now if option.maps_to_solution_status == RESOLVED else None

    db.flush()
    return history
