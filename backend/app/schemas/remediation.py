import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class StatusOptionCreate(BaseModel):
    key: str
    label: str
    maps_to_solution_status: str | None = None
    resets_aging: bool = True
    sort_order: int = 0


class StatusOptionUpdate(BaseModel):
    label: str | None = None
    maps_to_solution_status: str | None = None
    resets_aging: bool | None = None
    sort_order: int | None = None
    is_active: bool | None = None


class StatusOptionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    key: str
    label: str
    maps_to_solution_status: str | None
    resets_aging: bool
    sort_order: int
    is_active: bool


class MailIngestOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    message_id: str
    from_address: str
    matched_contact_id: uuid.UUID | None
    matched_ticket_id: uuid.UUID | None
    parsed_status_key: str | None
    ai_summary: str | None
    outcome: str
    received_at: datetime | None
    processed_at: datetime


class ReviewApplyIn(BaseModel):
    ticket_id: uuid.UUID
    status_key: str
    remark: str | None = None


class SendRequestIn(BaseModel):
    contact_ids: list[uuid.UUID]


class ContactTicketOut(BaseModel):
    ticket_id: uuid.UUID
    vulnerability_group_id: uuid.UUID
    vulnerability_name: str
    node_type: str
    oem_vendor: str | None
    priority_bucket: str | None
    risk_score: float | None
    current_status_key: str
    last_status_at: datetime | None
    first_sent_at: datetime | None
    reminder_count: int
