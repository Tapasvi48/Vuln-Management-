"""Bidirectional Jira sync for the remediation channel.

Direction out (platform -> Jira): every scoped ticket gets one Jira issue. The issue's
summary/priority/labels/description come from the vulnerability record, and the issue key +
browse URL are stored on the ticket so the UI can link straight to it.

Direction in (Jira -> platform): each linked issue's status is mapped onto an active
TicketStatusOption and applied through the same apply_status() the email channel and the UI
use, so one audit trail serves all channels.

Direction back out (platform -> Jira): when the ticket's own status option is ahead of what
Jira shows, the loop fires the matching workflow transition (destination status name equals
the option's label or key). jira_last_status is the memory that makes the loop idempotent in
both directions - a status only moves when it actually changed.
"""

import logging
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.contact import Contact
from app.models.remediation import RemediationTicket, TicketStatusOption
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation.jira_client import JiraClient, JiraError
from app.remediation.status import apply_status
from app.remediation.tickets import scoped_ranked_vulns, sync_tickets
from app.settings_store import get_jira_config, get_jira_secret

logger = logging.getLogger(__name__)

# Fallback mapping for the standard Jira workflow status names that do not collide with any
# admin-configured option label. Explicit options always win (matched by label or key first).
_JIRA_STATUS_FALLBACK = {
    "done": "resolved",
    "closed": "resolved",
    "resolved": "resolved",
    "to do": "acknowledged",
    "open": "acknowledged",
    "backlog": "acknowledged",
    "new": "acknowledged",
    "in progress": "in_progress",
    "reopened": "in_progress",
    "in review": "in_progress",
}

_PRIORITY_BY_BUCKET = {"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low"}


def get_jira_client(db: Session) -> JiraClient:
    """Client built from the effective (DB-over-env) Jira settings. Raises JiraError when
    any required value is missing."""
    config = get_jira_config(db)
    token = get_jira_secret(db)
    if not config["jira_server"] or not config["jira_email"] or not token:
        raise JiraError("Jira is not configured: server, email and API token are required")
    return JiraClient(
        server=config["jira_server"],
        email=config["jira_email"],
        api_token=token,
        project_key=config["jira_project_key"],
        issue_type=config["jira_issue_type"] or "Task",
    )


def jira_status_to_option_key(db: Session, status_name: str) -> str | None:
    """Map a Jira status name onto an active TicketStatusOption key: first by label/key
    (case-insensitive), then by the built-in fallback for standard Jira statuses."""
    if not status_name:
        return None
    name = status_name.strip()
    for opt in db.query(TicketStatusOption).filter(TicketStatusOption.is_active.is_(True)).all():
        if opt.key.lower() == name.lower() or (opt.label or "").lower() == name.lower():
            return opt.key
    return _JIRA_STATUS_FALLBACK.get(name.lower())


def _option_for_key(db: Session, key: str) -> TicketStatusOption | None:
    return (db.query(TicketStatusOption)
            .filter(TicketStatusOption.key == key, TicketStatusOption.is_active.is_(True))
            .one_or_none())


def _priority_name(vuln: VulnerabilityGroup) -> str:
    return _PRIORITY_BY_BUCKET.get((vuln.priority_bucket or "").lower(), "Medium")


def build_description(vuln: VulnerabilityGroup) -> str:
    """Plain-text description written to the Jira issue body (converted to ADF client-side)."""
    return "\n".join([
        f"Vulnerability: {vuln.vulnerability_name}",
        f"Node type: {vuln.node_type or 'n/a'}",
        f"OEM: {vuln.oem_vendor or 'n/a'}",
        f"LOB: {vuln.lob or 'n/a'}",
        f"Severity: {(vuln.priority_bucket or vuln.max_severity or 'unknown').title()}",
        f"Risk score: {vuln.risk_score if vuln.risk_score is not None else 'n/a'}",
        f"Solution status: {(vuln.solution_status or 'n/a').replace('_', ' ').title()}",
        f"Dedup key: {vuln.dedup_key}",
    ])


def _issue_status_name(client: JiraClient, ticket: RemediationTicket) -> str:
    issue = client.get_issue(ticket.jira_issue_key)
    return (issue.get("fields", {}) or {}).get("status", {}).get("name", "")


def ensure_issue(db: Session, client: JiraClient, ticket: RemediationTicket,
                 vuln: VulnerabilityGroup) -> None:
    """Create the Jira issue for a ticket that has none yet, then link key + URL back."""
    if ticket.jira_issue_key:
        return
    key, url = client.create_issue(
        summary=f"[{vuln.priority_bucket or vuln.max_severity or 'vuln'}] {vuln.vulnerability_name}",
        description=build_description(vuln),
        priority_name=_priority_name(vuln),
        labels=[vuln.lob or "vuln-platform"],
    )
    ticket.jira_issue_key = key
    ticket.jira_issue_url = url
    if ticket.first_sent_at is None:
        ticket.first_sent_at = datetime.now(timezone.utc)
    logger.info("Created Jira issue %s for ticket %s", key, ticket.id)


def push_status_to_jira(db: Session, client: JiraClient, ticket: RemediationTicket,
                        option: TicketStatusOption | None) -> bool:
    """Fire the workflow transition whose destination status matches the option (label or
    key). Returns True when Jira is now aligned with the local status."""
    if not ticket.jira_issue_key or option is None:
        return False
    current = _issue_status_name(client, ticket)
    target = (option.label or option.key).lower()
    if current.lower() == target:
        ticket.jira_last_status = current
        return True
    for transition in client.list_transitions(ticket.jira_issue_key):
        dest = (transition.get("to") or {}).get("name", "")
        if dest.lower() == option.key.lower() or dest.lower() == (option.label or "").lower():
            client.transition(ticket.jira_issue_key, transition["id"])
            ticket.jira_last_status = dest
            return True
    return False


def sync_one_ticket(db: Session, client: JiraClient, ticket: RemediationTicket,
                    vuln: VulnerabilityGroup) -> dict:
    """Create the issue if needed, then reconcile status in both directions. Never raises -
    a failure on one ticket is recorded and the rest of the sweep continues."""
    result = {"created": False, "pushed": False, "pulled": False, "error": None}
    try:
        was_linked = bool(ticket.jira_issue_key)
        ensure_issue(db, client, ticket, vuln)
        if ticket.jira_issue_key is None:
            return result
        result["created"] = not was_linked
        status_name = _issue_status_name(client, ticket)
        if ticket.jira_last_status == status_name:
            return result
        # Local status option ahead of Jira -> push the matching transition.
        option = _option_for_key(db, ticket.current_status_key)
        if option is not None and push_status_to_jira(db, client, ticket, option):
            result["pushed"] = True
            return result
        # Jira status ahead of local -> pull it through apply_status (the shared audit path).
        option_key = jira_status_to_option_key(db, status_name)
        if option_key and option_key != ticket.current_status_key:
            apply_status(db, ticket, option_key, channel="jira",
                         source_detail=ticket.jira_issue_key, applied_by="jira")
            result["pulled"] = True
        ticket.jira_last_status = status_name
    except JiraError as exc:
        result["error"] = str(exc)
        logger.warning("Jira sync failed for ticket %s: %s", ticket.id, exc)
    return result


def sync_contact(db: Session, client: JiraClient, contact: Contact) -> dict:
    """Create/reconcile a Jira issue for every ticket in the contact's scoped set."""
    stats = {"tickets": 0, "created": 0, "pushed": 0, "pulled": 0, "errors": 0}
    tickets = {t.vulnerability_group_id: t for t in sync_tickets(db, contact)}
    for vuln in scoped_ranked_vulns(db, contact):
        ticket = tickets.get(vuln.id)
        if ticket is None:
            continue
        stats["tickets"] += 1
        r = sync_one_ticket(db, client, ticket, vuln)
        stats["created"] += int(r["created"])
        stats["pushed"] += int(r["pushed"])
        stats["pulled"] += int(r["pulled"])
        stats["errors"] += int(r["error"] is not None)
    db.flush()
    return stats


def run_jira_sync(db: Session, client: JiraClient | None = None) -> dict:
    """Create missing issues for every contact's tickets and reconcile statuses both ways.
    Returns aggregate stats; a per-contact failure is logged and counted, never raised."""
    client = client or get_jira_client(db)
    total = {"contacts": 0, "tickets": 0, "created": 0, "pushed": 0, "pulled": 0, "errors": 0}
    for contact in db.query(Contact).order_by(Contact.name).all():
        stats = sync_contact(db, client, contact)
        total["contacts"] += 1
        for key in ("tickets", "created", "pushed", "pulled", "errors"):
            total[key] += stats[key]
    db.commit()
    return total
