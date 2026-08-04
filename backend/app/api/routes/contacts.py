import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.contact import Contact
from app.models.contact_type import ContactType
from app.models.line_of_business import LineOfBusiness
from app.schemas.contacts import ContactCreate, ContactOut, ContactUpdate

router = APIRouter(prefix="/api/contacts", tags=["contacts"])


def _lob_name(db: Session, lob_id: uuid.UUID | None) -> str | None:
    if lob_id is None:
        return None
    lob = db.get(LineOfBusiness, lob_id)
    return lob.name if lob is not None else None


def _contact_type_name(db: Session, contact_type_id: uuid.UUID | None) -> str | None:
    if contact_type_id is None:
        return None
    contact_type = db.get(ContactType, contact_type_id)
    return contact_type.label if contact_type is not None else None


def _to_out(db: Session, contact: Contact) -> ContactOut:
    return ContactOut(
        id=contact.id,
        name=contact.name,
        email=contact.email,
        role=contact.role,
        contact_type_id=contact.contact_type_id,
        contact_type_name=_contact_type_name(db, contact.contact_type_id),
        lob_id=contact.lob_id,
        lob_name=_lob_name(db, contact.lob_id),
        scope_mode=contact.scope_mode,
        scope_lob_id=contact.scope_lob_id,
        scope_filters=contact.scope_filters or {},
        created_at=contact.created_at,
    )


@router.get("", response_model=list[ContactOut])
def list_contacts(
    lob_id: uuid.UUID | None = None, db: Session = Depends(get_db)
) -> list[ContactOut]:
    query = db.query(Contact)
    if lob_id is not None:
        query = query.filter(Contact.lob_id == lob_id)
    contacts = query.order_by(Contact.created_at.desc()).all()
    return [_to_out(db, c) for c in contacts]


@router.post("", response_model=ContactOut, status_code=201)
def create_contact(payload: ContactCreate, db: Session = Depends(get_db)) -> ContactOut:
    if not payload.email.strip():
        raise HTTPException(status_code=400, detail="email must not be blank")

    contact = Contact(
        name=payload.name.strip(),
        email=payload.email.strip(),
        role=payload.role,
        contact_type_id=payload.contact_type_id,
        lob_id=payload.lob_id,
        scope_mode=payload.scope_mode,
        scope_lob_id=payload.scope_lob_id,
        scope_filters=payload.scope_filters,
    )
    db.add(contact)
    db.commit()
    db.refresh(contact)
    return _to_out(db, contact)


@router.get("/{contact_id}", response_model=ContactOut)
def get_contact(contact_id: uuid.UUID, db: Session = Depends(get_db)) -> ContactOut:
    contact = db.get(Contact, contact_id)
    if contact is None:
        raise HTTPException(status_code=404, detail="Contact not found")
    return _to_out(db, contact)


@router.patch("/{contact_id}", response_model=ContactOut)
def update_contact(
    contact_id: uuid.UUID, payload: ContactUpdate, db: Session = Depends(get_db)
) -> ContactOut:
    contact = db.get(Contact, contact_id)
    if contact is None:
        raise HTTPException(status_code=404, detail="Contact not found")

    updates = payload.model_dump(exclude_unset=True)
    if "email" in updates and updates["email"] is not None and not updates["email"].strip():
        raise HTTPException(status_code=400, detail="email must not be blank")
    for key, value in updates.items():
        setattr(contact, key, value)

    db.commit()
    db.refresh(contact)
    return _to_out(db, contact)


@router.delete("/{contact_id}", status_code=204)
def delete_contact(contact_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    contact = db.get(Contact, contact_id)
    if contact is None:
        raise HTTPException(status_code=404, detail="Contact not found")
    db.delete(contact)
    db.commit()
