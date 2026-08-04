import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import case, func
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.contact import Contact
from app.models.contact_type import ContactType
from app.models.email_template import EmailTemplate
from app.models.line_of_business import LineOfBusiness
from app.models.notification_log import NotificationLog
from app.models.template import VulnFieldDefinition
from app.models.vulnerability_group import VulnerabilityGroup
from app.notifications.digest import render_digest
from app.notifications.email_sender import EmailSendError, send_notification_email
from app.schemas.dashboard import CountBucket
from app.schemas.email_templates import (
    DigestGroupRow,
    DigestRecipient,
    EmailTemplateCreate,
    EmailTemplateOut,
    EmailTemplatePreview,
    EmailTemplateUpdate,
    ScopeCountRequest,
    ScopeCountResult,
    ScopeField,
    SendFailure,
    SendResult,
)
from app.vulnerability_groups.scope import resolve_scope

router = APIRouter(prefix="/api/email-templates", tags=["email-templates"])

_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
_SEVERITY_RANK_EXPR = case(
    *[
        (VulnerabilityGroup.max_severity == severity, rank)
        for rank, severity in enumerate(_SEVERITY_ORDER)
    ],
    else_=0,
)

# Named VulnerabilityGroup columns surfaced as scope-filter fields first, then the template
# (inventory/scan) custom fields. Labels follow the spec exactly.
_NAMED_FIELDS = [
    ("severity", "Severity", VulnerabilityGroup.max_severity),
    ("node_type", "Node type", VulnerabilityGroup.node_type),
    ("owner", "Owner", VulnerabilityGroup.owner),
    ("priority_bucket", "Priority bucket", VulnerabilityGroup.priority_bucket),
    ("solution_status", "Solution status", VulnerabilityGroup.solution_status),
    ("oem_vendor", "OEM vendor", VulnerabilityGroup.oem_vendor),
    ("software_product", "Software product", VulnerabilityGroup.software_product),
    ("software_version", "Software version", VulnerabilityGroup.software_version),
    ("tags", "Tags", None),
    ("lob", "Line of business", VulnerabilityGroup.lob),
]


def _distinct_column_values(db: Session, column) -> list[str]:
    rows = (
        db.query(column)
        .filter(column.isnot(None))
        .filter(column != "")
        .distinct()
        .limit(200)
        .all()
    )
    return [row[0] for row in rows if row[0] is not None and str(row[0]) != ""]


def _distinct_tag_values(db: Session) -> list[str]:
    rows = db.query(func.unnest(VulnerabilityGroup.tags)).distinct().limit(200).all()
    return [row[0] for row in rows if row[0]]


def _distinct_custom_values(db: Session, field_key: str) -> list[str]:
    expr = func.coalesce(
        func.nullif(VulnerabilityGroup.custom_fields[field_key].astext, ""), ""
    )
    rows = db.query(expr).filter(expr != "").distinct().limit(200).all()
    return [row[0] for row in rows if row[0]]


def _lob_name(db: Session, lob_id: uuid.UUID | None) -> str | None:
    if lob_id is None:
        return None
    lob = db.get(LineOfBusiness, lob_id)
    return lob.name if lob is not None else None


def _contact_label(db: Session, contact: Contact) -> str | None:
    if contact.contact_type_id is not None:
        contact_type = db.get(ContactType, contact.contact_type_id)
        if contact_type is not None:
            return contact_type.label
    return contact.role


def _to_out(db: Session, template: EmailTemplate) -> EmailTemplateOut:
    return EmailTemplateOut(
        id=template.id,
        name=template.name,
        subject=template.subject,
        body=template.body,
        lob_id=template.scope_lob_id,
        lob_name=_lob_name(db, template.scope_lob_id),
        scope_mode=template.scope_mode,
        scope_lob_id=template.scope_lob_id,
        scope_filters=template.scope_filters or {},
        to_contact_ids=template.to_contact_ids or [],
        cc_contact_ids=template.cc_contact_ids or [],
        created_at=template.created_at,
        updated_at=template.updated_at,
    )


def _resolve_contacts(db: Session, contact_ids: list) -> list[Contact]:
    """Load the contacts named by `contact_ids`, preserving the stored order and dropping any
    ids that no longer resolve (a contact deleted after the template was saved)."""
    resolved: list[Contact] = []
    for raw_id in contact_ids or []:
        try:
            contact = db.get(Contact, uuid.UUID(str(raw_id)))
        except (ValueError, TypeError):
            contact = None
        if contact is not None:
            resolved.append(contact)
    return resolved


def _recipient_out(db: Session, contact: Contact, group_count: int) -> DigestRecipient:
    return DigestRecipient(
        id=contact.id,
        name=contact.name,
        email=contact.email,
        role=_contact_label(db, contact),
        lob_name=_lob_name(db, contact.lob_id),
        group_count=group_count,
    )


def _severity_breakdown(groups) -> list[CountBucket]:
    breakdown: dict[str, int] = {}
    for group in groups:
        breakdown[group.max_severity] = breakdown.get(group.max_severity, 0) + 1
    return [
        CountBucket(key=key, count=count)
        for key, count in sorted(
            breakdown.items(),
            key=lambda kv: (
                _SEVERITY_ORDER.index(kv[0]) if kv[0] in _SEVERITY_ORDER else 99,
                kv[0],
            ),
        )
    ]


def _digest_group_row(group: VulnerabilityGroup) -> DigestGroupRow:
    return DigestGroupRow(
        vulnerability_name=group.vulnerability_name,
        max_severity=group.max_severity,
        host_count=group.host_count,
        lob=group.lob,
        owner=group.owner,
    )


@router.get("", response_model=list[EmailTemplateOut])
def list_email_templates(
    lob_id: uuid.UUID | None = None, db: Session = Depends(get_db)
) -> list[EmailTemplateOut]:
    query = db.query(EmailTemplate)
    if lob_id is not None:
        query = query.filter(EmailTemplate.scope_lob_id == lob_id)
    templates = query.order_by(EmailTemplate.updated_at.desc()).all()
    return [_to_out(db, t) for t in templates]


@router.post("", response_model=EmailTemplateOut, status_code=201)
def create_email_template(
    payload: EmailTemplateCreate, db: Session = Depends(get_db)
) -> EmailTemplateOut:
    if not payload.name.strip():
        raise HTTPException(status_code=400, detail="name must not be blank")
    if not payload.subject.strip():
        raise HTTPException(status_code=400, detail="subject must not be blank")

    template = EmailTemplate(
        name=payload.name.strip(),
        subject=payload.subject.strip(),
        body=payload.body,
        scope_mode=payload.scope_mode,
        scope_lob_id=payload.scope_lob_id,
        scope_filters=payload.scope_filters,
        to_contact_ids=[str(cid) for cid in payload.to_contact_ids],
        cc_contact_ids=[str(cid) for cid in payload.cc_contact_ids],
    )
    db.add(template)
    db.commit()
    db.refresh(template)
    return _to_out(db, template)


@router.get("/fields", response_model=list[ScopeField])
def list_scope_fields(db: Session = Depends(get_db)) -> list[ScopeField]:
    """Distinct values for every field an admin can filter a digest's scope on.

    Named VulnerabilityGroup columns first (with their existing distinct values), then the
    inventory/scan template fields (distinct custom_fields values, falling back to the
    field's configured options when a field has never been populated).
    """
    fields: list[ScopeField] = []
    for field_key, label, column in _NAMED_FIELDS:
        if field_key == "tags":
            values = _distinct_tag_values(db)
        else:
            values = _distinct_column_values(db, column)
        fields.append(ScopeField(field_key=field_key, label=label, source="group", values=values))

    template_fields = (
        db.query(VulnFieldDefinition)
        .filter(VulnFieldDefinition.source.in_(["inventory", "scan"]))
        .order_by(VulnFieldDefinition.sort_order.asc())
        .all()
    )
    for field in template_fields:
        values = _distinct_custom_values(db, field.field_key)
        if not values:
            values = [str(value) for value in (field.options or []) if value]
        fields.append(
            ScopeField(field_key=field.field_key, label=field.label, source=field.source, values=values)
        )
    return fields


@router.get("/{template_id}", response_model=EmailTemplateOut)
def get_email_template(
    template_id: uuid.UUID, db: Session = Depends(get_db)
) -> EmailTemplateOut:
    template = db.get(EmailTemplate, template_id)
    if template is None:
        raise HTTPException(status_code=404, detail="Email template not found")
    return _to_out(db, template)


@router.patch("/{template_id}", response_model=EmailTemplateOut)
def update_email_template(
    template_id: uuid.UUID, payload: EmailTemplateUpdate, db: Session = Depends(get_db)
) -> EmailTemplateOut:
    template = db.get(EmailTemplate, template_id)
    if template is None:
        raise HTTPException(status_code=404, detail="Email template not found")

    updates = payload.model_dump(exclude_unset=True)
    for key, value in updates.items():
        # Contact-id lists are stored as strings in JSONB, not UUID objects.
        if key in ("to_contact_ids", "cc_contact_ids") and value is not None:
            value = [str(cid) for cid in value]
        setattr(template, key, value)

    db.commit()
    db.refresh(template)
    return _to_out(db, template)


@router.delete("/{template_id}", status_code=204)
def delete_email_template(template_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    template = db.get(EmailTemplate, template_id)
    if template is None:
        raise HTTPException(status_code=404, detail="Email template not found")
    db.delete(template)
    db.commit()


@router.post("/scope-count", response_model=ScopeCountResult)
def scope_count(
    payload: ScopeCountRequest, db: Session = Depends(get_db)
) -> ScopeCountResult:
    """Live counts for a scope the admin is still building, no template row required.

    matched_count = groups matching the LOB and field filters; total_count = every group in
    the same LOB before the field filters, so the UI can read "N of M"; severity_breakdown =
    the matched groups' distribution by severity.
    """
    query, _ = resolve_scope(
        db,
        scope_mode=payload.scope_mode,
        scope_lob_id=payload.scope_lob_id,
        scope_filters=payload.scope_filters,
    )
    groups = query.all()
    total_query, _ = resolve_scope(
        db, scope_mode="lob", scope_lob_id=payload.scope_lob_id, scope_filters=None
    )
    return ScopeCountResult(
        matched_count=len(groups),
        total_count=total_query.count(),
        severity_breakdown=_severity_breakdown(groups),
    )


@router.post("/{template_id}/preview", response_model=EmailTemplatePreview)
def preview_email_template(
    template_id: uuid.UUID, db: Session = Depends(get_db)
) -> EmailTemplatePreview:
    template = db.get(EmailTemplate, template_id)
    if template is None:
        raise HTTPException(status_code=404, detail="Email template not found")

    query, lob_name = resolve_scope(
        db,
        scope_mode=template.scope_mode,
        scope_lob_id=template.scope_lob_id,
        scope_filters=template.scope_filters,
    )
    groups = query.order_by(
        _SEVERITY_RANK_EXPR.desc(), VulnerabilityGroup.host_count.desc()
    ).all()
    total_query, _ = resolve_scope(
        db, scope_mode="lob", scope_lob_id=template.scope_lob_id, scope_filters=None
    )

    # The real email that would go out, so the admin sees exactly what recipients receive.
    subject, _text_body, html_body = render_digest(
        template=template, groups=groups, lob_name=lob_name
    )

    to_contacts = _resolve_contacts(db, template.to_contact_ids)
    cc_contacts = _resolve_contacts(db, template.cc_contact_ids)

    return EmailTemplatePreview(
        group_count=len(groups),
        total_count=total_query.count(),
        severity_breakdown=_severity_breakdown(groups),
        sample_groups=[_digest_group_row(g) for g in groups[:20]],
        rendered_subject=subject,
        rendered_html=html_body,
        to_recipients=[_recipient_out(db, c, len(groups)) for c in to_contacts],
        cc_recipients=[_recipient_out(db, c, len(groups)) for c in cc_contacts],
    )


@router.post("/{template_id}/send", response_model=SendResult)
def send_email_template(
    template_id: uuid.UUID, db: Session = Depends(get_db)
) -> SendResult:
    template = db.get(EmailTemplate, template_id)
    if template is None:
        raise HTTPException(status_code=404, detail="Email template not found")

    query, lob_name = resolve_scope(
        db,
        scope_mode=template.scope_mode,
        scope_lob_id=template.scope_lob_id,
        scope_filters=template.scope_filters,
    )
    groups = query.order_by(
        _SEVERITY_RANK_EXPR.desc(), VulnerabilityGroup.host_count.desc()
    ).all()
    if not groups:
        raise HTTPException(
            status_code=400,
            detail="This scope matches no vulnerabilities — there is nothing to send.",
        )

    to_contacts = _resolve_contacts(db, template.to_contact_ids)
    cc_contacts = _resolve_contacts(db, template.cc_contact_ids)
    if not to_contacts:
        raise HTTPException(
            status_code=400,
            detail="This template has no To recipients. Add at least one contact to the To field.",
        )

    subject, body, html_body = render_digest(
        template=template, groups=groups, lob_name=lob_name
    )
    to_addresses = [c.email for c in to_contacts]
    cc_addresses = [c.email for c in cc_contacts]
    top_group = groups[0]

    # One message: To addressed, Cc copied. Each addressed recipient is logged individually so
    # the notification log still records who the digest reached.
    error: str | None = None
    try:
        send_notification_email(
            to_addresses=to_addresses,
            cc=cc_addresses,
            subject=subject,
            body=body,
            html_body=html_body,
        )
    except EmailSendError as exc:
        error = str(exc)

    all_contacts = to_contacts + cc_contacts
    for contact in all_contacts:
        log = NotificationLog(
            vulnerability_group_id=top_group.id,
            recipient=contact.email,
            subject=subject,
            status="failed" if error else "sent",
        )
        if error:
            log.error_message = error[:2000]
        db.add(log)
    db.commit()

    if error:
        return SendResult(
            sent=0,
            failed=[SendFailure(recipient=c.email, error=error) for c in all_contacts],
        )
    return SendResult(sent=len(all_contacts), failed=[])
