import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class ContactOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    email: str
    role: str | None
    contact_type_id: uuid.UUID | None
    contact_type_name: str | None
    lob_id: uuid.UUID | None
    lob_name: str | None
    scope_mode: str
    scope_lob_id: uuid.UUID | None
    scope_filters: dict
    created_at: datetime


class ContactCreate(BaseModel):
    name: str
    email: str
    role: str | None = None
    contact_type_id: uuid.UUID | None = None
    lob_id: uuid.UUID | None = None
    scope_mode: str = "lob"
    scope_lob_id: uuid.UUID | None = None
    scope_filters: dict = {}


class ContactUpdate(BaseModel):
    name: str | None = None
    email: str | None = None
    role: str | None = None
    contact_type_id: uuid.UUID | None = None
    lob_id: uuid.UUID | None = None
    scope_mode: str | None = None
    scope_lob_id: uuid.UUID | None = None
    scope_filters: dict | None = None
