import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.remediation import TicketStatusOption
from app.schemas.remediation import StatusOptionCreate, StatusOptionOut, StatusOptionUpdate

router = APIRouter(prefix="/api/ticket-status-options", tags=["ticket-status-options"])


@router.get("", response_model=list[StatusOptionOut])
def list_options(db: Session = Depends(get_db)) -> list[StatusOptionOut]:
    rows = db.query(TicketStatusOption).order_by(TicketStatusOption.sort_order.asc()).all()
    return [StatusOptionOut.model_validate(r) for r in rows]


@router.post("", response_model=StatusOptionOut, status_code=201)
def create_option(payload: StatusOptionCreate, db: Session = Depends(get_db)) -> StatusOptionOut:
    if db.query(TicketStatusOption).filter(TicketStatusOption.key == payload.key).one_or_none():
        raise HTTPException(status_code=400, detail="An option with this key already exists")
    option = TicketStatusOption(**payload.model_dump())
    db.add(option)
    db.commit()
    db.refresh(option)
    return StatusOptionOut.model_validate(option)


@router.patch("/{option_id}", response_model=StatusOptionOut)
def update_option(option_id: uuid.UUID, payload: StatusOptionUpdate, db: Session = Depends(get_db)) -> StatusOptionOut:
    option = db.get(TicketStatusOption, option_id)
    if option is None:
        raise HTTPException(status_code=404, detail="Option not found")
    for k, v in payload.model_dump(exclude_unset=True).items():
        setattr(option, k, v)
    db.commit()
    db.refresh(option)
    return StatusOptionOut.model_validate(option)


@router.delete("/{option_id}", status_code=204)
def deactivate_option(option_id: uuid.UUID, db: Session = Depends(get_db)) -> None:
    option = db.get(TicketStatusOption, option_id)
    if option is None:
        raise HTTPException(status_code=404, detail="Option not found")
    option.is_active = False
    db.commit()
