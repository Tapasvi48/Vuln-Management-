import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class ContactTypeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    key: str
    label: str
    scope: str
    is_builtin: bool
    created_at: datetime
    in_use: int = 0


class ContactTypeCreate(BaseModel):
    key: str
    label: str
    scope: str = "lob"


class ContactTypeUpdate(BaseModel):
    label: str | None = None
    scope: str | None = None
