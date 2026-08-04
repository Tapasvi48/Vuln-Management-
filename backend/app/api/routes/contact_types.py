import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.contact import Contact
from app.models.contact_type import ContactType
from app.schemas.contact_types import ContactTypeCreate, ContactTypeOut, ContactTypeUpdate

router = APIRouter(prefix="/api/contact-types", tags=["contact-types"])


def _to_out(db: Session, contact_type: ContactType) -> ContactTypeOut:
    in_use = (
        db.query(func.count(Contact.id))
        .filter(Contact.contact_type_id == contact_type.id)
        .scalar()
        or 0
    )
    return ContactTypeOut(
        id=contact_type.id,
        key=contact_type.key,
        label=contact_type.label,
        scope=contact_type.scope,
        is_builtin=contact_type.is_builtin,
        created_at=contact_type.created_at,
        in_use=in_use,
    )


@router.get("", response_model=list[ContactTypeOut])
def list_contact_types(db: Session = Depends(get_db)) -> list[ContactTypeOut]:
    types = db.query(ContactType).order_by(ContactType.created_at).all()
    return [_to_out(db, t) for t in types]


@router.post("", response_model=ContactTypeOut, status_code=201)
def create_contact_type(
    payload: ContactTypeCreate, db: Session = Depends(get_db)
) -> ContactTypeOut:
    key = payload.key.strip().lower().replace(" ", "_")
    if not key:
        raise HTTPException(status_code=400, detail="key must not be blank")
    if not payload.label.strip():
        raise HTTPException(status_code=400, detail="label must not be blank")
    if db.query(ContactType).filter(ContactType.key == key).first() is not None:
        raise HTTPException(status_code=400, detail="A contact type with this key already exists")

    contact_type = ContactType(
        key=key,
        label=payload.label.strip(),
        scope=payload.scope or "lob",
    )
    db.add(contact_type)
    db.commit()
    db.refresh(contact_type)
    return _to_out(db, contact_type)


@router.patch("/{contact_type_id}", response_model=ContactTypeOut)
def update_contact_type(
    contact_type_id: uuid.UUID,
    payload: ContactTypeUpdate,
    db: Session = Depends(get_db),
) -> ContactTypeOut:
    contact_type = db.get(ContactType, contact_type_id)
    if contact_type is None:
        raise HTTPException(status_code=404, detail="Contact type not found")

    updates = payload.model_dump(exclude_unset=True)
    if "label" in updates and updates["label"] is not None and not updates["label"].strip():
        raise HTTPException(status_code=400, detail="label must not be blank")
    for key, value in updates.items():
        setattr(contact_type, key, value)

    db.commit()
    db.refresh(contact_type)
    return _to_out(db, contact_type)


@router.delete("/{contact_type_id}", status_code=204)
def delete_contact_type(
    contact_type_id: uuid.UUID, db: Session = Depends(get_db)
) -> None:
    contact_type = db.get(ContactType, contact_type_id)
    if contact_type is None:
        raise HTTPException(status_code=404, detail="Contact type not found")
    if contact_type.is_builtin:
        raise HTTPException(status_code=400, detail="Built-in contact types cannot be deleted")

    in_use = (
        db.query(func.count(Contact.id))
        .filter(Contact.contact_type_id == contact_type_id)
        .scalar()
        or 0
    )
    if in_use:
        raise HTTPException(
            status_code=400,
            detail=f"{in_use} contact(s) still reference this type; reassign them first",
        )

    db.delete(contact_type)
    db.commit()
