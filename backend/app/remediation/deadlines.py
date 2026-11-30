"""Remediation deadlines, vendor follow-up, automatic closure and exceptions.

Deadline
--------
A vulnerability is due `sla_days[priority]` days after it was first seen. On a node at or
above the critical-node threshold the allowance is multiplied by critical_node_factor (half,
by default): the same Critical finding is a 7-day job on a web server and a 3-day job on an
HSS. A vulnerability with no priority yet has no deadline.

State, in the order it is decided
---------------------------------
  resolved   - closed, by a person or automatically.
  exception  - an approved, unexpired exception (SOD) is on file; not counted as a breach.
  overdue    - past the due date.
  due_soon   - within due_soon_days of it.
  on_track   - everything else with a deadline.
  unscored   - no priority, so no deadline.
"Awaiting vendor" is a solution status, not a state: the clock keeps running, because a
vendor being slow does not make the node any safer.

What happens without anyone doing anything
------------------------------------------
* sweep(): when a vendor follow-up date passes (status Solution not available), the owner is emailed (if SMTP is
  configured), the event is logged and the next date is set. Exceptions need no sweep: one
  stops applying the moment its expiry date passes (app/remediation/exceptions.py).
* app/remediation/lifecycle.py: after a scan is ingested, each vulnerability's hosts are
  replayed against their scan history; one fixed on every host is closed, one that comes
  back is reopened.
"""

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.models.app_setting import AppSetting
from app.models.solution_status import (
    SOLUTION_NOT_AVAILABLE,
    RESOLVED,
)
from app.models.vulnerability_group import VulnEvent, VulnerabilityGroup
from app.settings_store import set_setting

logger = logging.getLogger(__name__)

POLICY_KEY = "remediation_policy"
BUCKETS = ("critical", "high", "medium", "low")

DEFAULT_POLICY = {
    "sla_days": {"critical": 7, "high": 30, "medium": 60, "low": 90},
    # Nodes rated at or above this get critical_node_factor x the allowance. 0 = off.
    "critical_node_threshold": 8,
    "critical_node_factor": 0.5,
    "due_soon_days": 7,
    # Days between automatic vendor follow-ups.
    "followup_interval_days": 7,
    # Close a vulnerability when a later scan of the same hosts no longer reports it.
    "auto_close": True,
    # Let a scan run with a different policy close a finding. Off: only the same scan
    # policy that detected it can confirm the fix (a discovery scan never ran the check).
    "close_across_policies": False,
}

STATES = ("overdue", "due_soon", "on_track", "exception", "resolved", "unscored")


def _int(value, default, low, high) -> int:
    try:
        return max(low, min(high, int(value)))
    except (TypeError, ValueError):
        return default


def normalize_policy(policy: dict | None) -> dict:
    policy = policy or {}
    d = DEFAULT_POLICY
    sla = policy.get("sla_days") or {}
    try:
        factor = max(0.1, min(1.0, float(policy.get("critical_node_factor", d["critical_node_factor"]))))
    except (TypeError, ValueError):
        factor = d["critical_node_factor"]
    return {
        "sla_days": {b: _int(sla.get(b), d["sla_days"][b], 1, 3650) for b in BUCKETS},
        "critical_node_threshold": _int(
            policy.get("critical_node_threshold"), d["critical_node_threshold"], 0, 10
        ),
        "critical_node_factor": factor,
        "due_soon_days": _int(policy.get("due_soon_days"), d["due_soon_days"], 0, 365),
        "followup_interval_days": _int(
            policy.get("followup_interval_days"), d["followup_interval_days"], 1, 365
        ),
        "auto_close": bool(policy.get("auto_close", d["auto_close"])),
        "close_across_policies": bool(policy.get("close_across_policies", d["close_across_policies"])),
    }


def get_policy(db: Session) -> dict:
    row = db.get(AppSetting, POLICY_KEY)
    return normalize_policy(dict(row.value) if row is not None and row.value else None)


def set_policy(db: Session, policy: dict) -> None:
    set_setting(db, POLICY_KEY, normalize_policy(policy))


def node_criticality_of(group: VulnerabilityGroup) -> int | None:
    """The node criticality the last scoring run used for this group, if it has been scored."""
    value = ((group.score_breakdown or {}).get("node_criticality") or {}).get("value")
    return int(value) if isinstance(value, (int, float)) else None


def sla_days_for(group: VulnerabilityGroup, policy: dict) -> int | None:
    bucket = group.priority_bucket
    if bucket not in policy["sla_days"]:
        return None
    days = policy["sla_days"][bucket]
    threshold = policy["critical_node_threshold"]
    criticality = node_criticality_of(group)
    if threshold > 0 and criticality is not None and criticality >= threshold:
        days = max(1, round(days * policy["critical_node_factor"]))
    return days


def tracking_for(
    group: VulnerabilityGroup, policy: dict, now: datetime | None = None, exception=None
) -> dict:
    """Deadline and state for one group - see the module docstring for the order.
    `exception` is the in-force RiskException covering it, if any (exceptions.ExceptionIndex)."""
    now = now or datetime.now(timezone.utc)
    sla_days = sla_days_for(group, policy)
    first_seen = group.first_seen_at or now
    due_at = first_seen + timedelta(days=sla_days) if sla_days is not None else None
    days_left = (due_at - now).total_seconds() / 86400.0 if due_at is not None else None
    if group.solution_status == RESOLVED:
        state = "resolved"
    elif exception is not None:
        state = "exception"
    elif due_at is None:
        state = "unscored"
    elif days_left < 0:
        state = "overdue"
    elif days_left <= policy["due_soon_days"]:
        state = "due_soon"
    else:
        state = "on_track"
    return {
        "state": state,
        "sla_days": sla_days,
        "due_at": due_at,
        "days_left": None if days_left is None else round(days_left, 1),
        "age_days": round((now - first_seen).total_seconds() / 86400.0, 1),
        "vendor_dependent": group.solution_status == SOLUTION_NOT_AVAILABLE,
        "exception": exception,
    }


def log_event(
    db: Session, group: VulnerabilityGroup, kind: str, detail: str, actor: str = "user"
) -> VulnEvent:
    if actor == "user":
        from app.auth import actor_name

        actor = actor_name()
    event = VulnEvent(vulnerability_group_id=group.id, kind=kind, detail=detail, actor=actor[:64])
    db.add(event)
    return event


def set_status(
    db: Session,
    group: VulnerabilityGroup,
    status: str,
    *,
    actor: str = "user",
    reason: str | None = None,
    closed_reason: str = "manual",
    now: datetime | None = None,
) -> None:
    """The one place solution_status changes with its side effects: resolved_at and
    closed_reason kept truthful, and the change written to the event log."""
    now = now or datetime.now(timezone.utc)
    previous = group.solution_status
    if previous == status:
        return
    group.solution_status = status
    if status == RESOLVED:
        group.resolved_at = now
        group.closed_reason = closed_reason
        group.next_followup_at = None
    else:
        group.resolved_at = None
        group.closed_reason = None
    if status != SOLUTION_NOT_AVAILABLE:
        group.next_followup_at = None
    label = status.replace("_", " ")
    log_event(
        db, group, "status",
        f"{previous.replace('_', ' ')} → {label}" + (f" — {reason}" if reason else ""),
        actor,
    )


def _notify_owner(group: VulnerabilityGroup, subject: str, body: str) -> str:
    """Emails the owner; returns a short outcome for the event log. Never raises."""
    if not group.owner or "@" not in group.owner:
        return "no owner email on file"
    try:
        from app.notifications.email_sender import send_notification_email

        send_notification_email(to_address=group.owner, subject=subject, body=body)
        return f"emailed {group.owner}"
    except Exception as exc:  # noqa: BLE001 - SMTP not configured is the common case
        return f"email not sent ({type(exc).__name__})"


def sweep(db: Session, now: datetime | None = None) -> dict:
    """Automatic vendor follow-up. Safe to run as often as you like: each
    due follow-up is handled once, because handling it moves its date forward."""
    now = now or datetime.now(timezone.utc)
    policy = get_policy(db)
    interval = timedelta(days=policy["followup_interval_days"])

    due = (
        db.query(VulnerabilityGroup)
        .filter(
            VulnerabilityGroup.solution_status == SOLUTION_NOT_AVAILABLE,
            VulnerabilityGroup.next_followup_at.isnot(None),
            VulnerabilityGroup.next_followup_at <= now,
        )
        .all()
    )
    for group in due:
        vendor = group.vendor_name or "the vendor"
        ref = f" (case {group.vendor_case_ref})" if group.vendor_case_ref else ""
        outcome = _notify_owner(
            group,
            f"Follow up with {vendor}: {group.vulnerability_name}",
            f"A fix for '{group.vulnerability_name}' on {group.node_type} ({group.lob}) is "
            f"awaiting {vendor}{ref}. Follow-up #{(group.followup_count or 0) + 1} is due.\n"
            "Please chase the vendor and update the status in the vulnerability platform.",
        )
        group.followup_count = (group.followup_count or 0) + 1
        group.last_followup_at = now
        group.next_followup_at = now + interval
        log_event(
            db, group, "followup",
            f"Follow-up #{group.followup_count} with {vendor}{ref} due — {outcome}. "
            f"Next on {group.next_followup_at.date().isoformat()}.",
            "system",
        )

    db.commit()
    return {"followups": len(due)}
