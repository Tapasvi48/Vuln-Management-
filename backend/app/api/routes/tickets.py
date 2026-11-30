"""Remediation tickets API. Flow and rules: app/remediation/tickets.py."""

import uuid
from datetime import date

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.solution_status import RESOLVED
from app.models.ticket import TICKET_STATUS_LABELS, TICKET_STATUSES, Ticket, TicketEvent, TicketVulnerability
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation import ticketing as svc

router = APIRouter(prefix="/api/tickets", tags=["tickets"])


class TicketCreate(BaseModel):
    vulnerability_ids: list[uuid.UUID]
    title: str = ""
    assignee: str | None = None
    due_date: date | None = None
    notes: str | None = None
    external_ref: str | None = None


class TicketUpdate(BaseModel):
    status: str | None = None
    comment: str | None = None
    assignee: str | None = None
    due_date: date | None = None
    title: str | None = None
    external_ref: str | None = None


def _summary(db: Session, t: Ticket, counts: dict | None = None) -> dict:
    total, open_, hosts = (counts or {}).get(t.id, (0, 0, 0))
    overdue = bool(t.due_date and t.status not in ("resolved", "verified") and t.due_date < date.today())
    return {
        "id": str(t.id), "ref": t.ref, "title": t.title, "status": t.status,
        "status_label": TICKET_STATUS_LABELS.get(t.status, t.status), "priority": t.priority,
        "assignee": t.assignee, "due_date": t.due_date.isoformat() if t.due_date else None, "overdue": overdue,
        "lob": t.lob, "external_ref": t.external_ref, "notes": t.notes,
        "vulnerabilities": total, "vulnerabilities_open": open_, "hosts_open": hosts,
        "created_at": t.created_at.isoformat() if t.created_at else None,
        "updated_at": t.updated_at.isoformat() if t.updated_at else None,
        "resolved_at": t.resolved_at.isoformat() if t.resolved_at else None,
        "verified_at": t.verified_at.isoformat() if t.verified_at else None,
    }


def _counts(db: Session, ticket_ids: list) -> dict:
    if not ticket_ids:
        return {}
    rows = (
        db.query(TicketVulnerability.ticket_id, func.count(VulnerabilityGroup.id),
                 func.count(VulnerabilityGroup.id).filter(VulnerabilityGroup.solution_status != RESOLVED),
                 func.coalesce(func.sum(VulnerabilityGroup.open_host_count).filter(VulnerabilityGroup.solution_status != RESOLVED), 0))
        .join(VulnerabilityGroup, VulnerabilityGroup.id == TicketVulnerability.vulnerability_group_id)
        .filter(TicketVulnerability.ticket_id.in_(ticket_ids)).group_by(TicketVulnerability.ticket_id).all()
    )
    return {r[0]: (r[1], r[2], int(r[3] or 0)) for r in rows}


@router.get("")
def list_tickets(status: str = "", assignee: str = "", search: str = "", lob: str = "",
                 limit: int = 100, offset: int = 0, db: Session = Depends(get_db)) -> dict:
    svc.refresh_verification(db)
    base = db.query(Ticket)
    if lob:
        base = base.filter(Ticket.lob == lob)
    if assignee:
        base = base.filter(Ticket.assignee == assignee)
    if search:
        like = f"%{search.strip()}%"
        num = search.strip().upper().removeprefix("TKT-").lstrip("0")
        base = base.filter(or_(Ticket.title.ilike(like), Ticket.assignee.ilike(like), Ticket.external_ref.ilike(like),
                               Ticket.number == int(num)) if num.isdigit() else
                           or_(Ticket.title.ilike(like), Ticket.assignee.ilike(like), Ticket.external_ref.ilike(like)))
    by_status = dict(base.with_entities(Ticket.status, func.count(Ticket.id)).group_by(Ticket.status).all())
    query = base
    if status == "active":
        query = query.filter(Ticket.status.in_(("open", "in_progress", "waiting_vendor")))
    elif status:
        query = query.filter(Ticket.status == status)
    total = query.count()
    rows = (query.order_by(Ticket.status.in_(("resolved", "verified")), Ticket.due_date.asc().nullslast(),
                           Ticket.number.desc()).offset(offset).limit(max(1, min(500, limit))).all())
    counts = _counts(db, [t.id for t in rows])
    assignees = sorted(a for (a,) in db.query(Ticket.assignee).distinct().all() if a)
    return {
        "total": total,
        "counts": {s: by_status.get(s, 0) for s in TICKET_STATUSES} | {
            "active": sum(by_status.get(s, 0) for s in ("open", "in_progress", "waiting_vendor"))},
        "assignees": assignees,
        "items": [_summary(db, t, counts) for t in rows],
    }


@router.post("", status_code=201)
def create_ticket(payload: TicketCreate, db: Session = Depends(get_db)) -> dict:
    try:
        ticket = svc.create(db, payload.vulnerability_ids, payload.title, payload.assignee,
                            payload.due_date, payload.notes, payload.external_ref)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _summary(db, ticket, _counts(db, [ticket.id]))


def _get(db: Session, ticket_id: uuid.UUID) -> Ticket:
    ticket = db.get(Ticket, ticket_id)
    if ticket is None:
        raise HTTPException(status_code=404, detail="Ticket not found")
    return ticket


@router.get("/for-vulnerability/{group_id}")
def tickets_for_vulnerability(group_id: uuid.UUID, db: Session = Depends(get_db)) -> list[dict]:
    rows = (db.query(Ticket).join(TicketVulnerability, TicketVulnerability.ticket_id == Ticket.id)
            .filter(TicketVulnerability.vulnerability_group_id == group_id).order_by(Ticket.number.desc()).all())
    return [{"id": str(t.id), "ref": t.ref, "title": t.title, "status": t.status,
             "status_label": TICKET_STATUS_LABELS.get(t.status, t.status), "assignee": t.assignee} for t in rows]


@router.get("/{ticket_id}")
def get_ticket(ticket_id: uuid.UUID, db: Session = Depends(get_db)) -> dict:
    ticket = _get(db, ticket_id)
    out = _summary(db, ticket, _counts(db, [ticket.id]))
    out["vulnerability_items"] = [
        {"id": str(g.id), "vulnerability_name": g.vulnerability_name, "node_type": g.node_type, "lob": g.lob,
         "priority_bucket": g.priority_bucket, "risk_score": g.risk_score, "solution_status": g.solution_status,
         "open_hosts": g.open_host_count if g.solution_status != RESOLVED else 0}
        for g in sorted(svc.linked_groups(db, ticket), key=lambda g: (g.solution_status == RESOLVED, -(g.risk_score or 0)))
    ]
    out["events"] = [
        {"kind": e.kind, "detail": e.detail, "actor": e.actor, "at": e.at.isoformat() if e.at else None}
        for e in db.query(TicketEvent).filter(TicketEvent.ticket_id == ticket.id).order_by(TicketEvent.at.desc()).all()
    ]
    return out


@router.patch("/{ticket_id}")
def update_ticket(ticket_id: uuid.UUID, payload: TicketUpdate, db: Session = Depends(get_db)) -> dict:
    ticket = _get(db, ticket_id)
    data = payload.model_dump(exclude_unset=True)
    try:
        if data.get("status"):
            svc.set_status(db, ticket, data["status"], data.get("comment"))
        elif data.get("comment"):
            svc.event(db, ticket, "comment", data["comment"].strip())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if "assignee" in data and (data["assignee"] or None) != ticket.assignee:
        ticket.assignee = (data["assignee"] or "").strip() or None
        svc.event(db, ticket, "assigned", f"Assigned to {ticket.assignee}" if ticket.assignee else "Unassigned")
    if "due_date" in data and data["due_date"] != ticket.due_date:
        ticket.due_date = data["due_date"]
        svc.event(db, ticket, "due", f"Due {ticket.due_date.isoformat()}" if ticket.due_date else "Due date removed")
    for field in ("title", "external_ref"):
        if field in data and data[field] is not None:
            setattr(ticket, field, data[field].strip()[:300] or getattr(ticket, field))
    db.commit()
    return get_ticket(ticket.id, db)


@router.post("/{ticket_id}/vulnerabilities")
def add_vulnerabilities(ticket_id: uuid.UUID, payload: dict, db: Session = Depends(get_db)) -> dict:
    ticket = _get(db, ticket_id)
    have = {r[0] for r in db.query(TicketVulnerability.vulnerability_group_id).filter(TicketVulnerability.ticket_id == ticket.id)}
    added = 0
    for gid in payload.get("ids") or []:
        gid = uuid.UUID(str(gid))
        if gid not in have:
            db.add(TicketVulnerability(ticket_id=ticket.id, vulnerability_group_id=gid))
            added += 1
    if added:
        svc.event(db, ticket, "linked", f"Added {added} vulnerabilit{'y' if added == 1 else 'ies'}")
        ticket.priority = svc.worst_priority(svc.linked_groups(db, ticket)) or ticket.priority
    db.commit()
    return {"added": added}
