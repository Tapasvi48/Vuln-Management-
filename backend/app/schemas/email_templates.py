import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from app.schemas.dashboard import CountBucket


class ScopeField(BaseModel):
    """A field an admin can filter a digest's vulnerability scope on.

    source: "group" = one of the VulnerabilityGroup columns, "inventory"/"scan" = a
    template field stored in VulnerabilityGroup.custom_fields.
    """

    field_key: str
    label: str
    source: str
    values: list[str]


class DigestGroupRow(BaseModel):
    vulnerability_name: str
    max_severity: str
    host_count: int
    lob: str
    owner: str | None


class DigestRecipient(BaseModel):
    id: uuid.UUID
    name: str
    email: str
    role: str | None
    lob_name: str | None
    group_count: int


class ScopeCountRequest(BaseModel):
    """A live scope, sent while the admin is still building it (no template row yet)."""

    scope_mode: str = "lob"
    scope_lob_id: uuid.UUID | None = None
    scope_filters: dict = {}


class ScopeCountResult(BaseModel):
    """Counts for a scope: how many groups match, the LOB total before field filters, and
    the severity distribution of the matched groups."""

    matched_count: int
    total_count: int
    severity_breakdown: list[CountBucket]


class EmailTemplatePreview(BaseModel):
    group_count: int
    total_count: int
    severity_breakdown: list[CountBucket]
    sample_groups: list[DigestGroupRow]
    # The actual email that would be sent, rendered from the template against its scope.
    rendered_subject: str
    rendered_html: str
    # Explicit recipients this template addresses (To) and copies (Cc).
    to_recipients: list[DigestRecipient]
    cc_recipients: list[DigestRecipient]


class SendFailure(BaseModel):
    recipient: str
    error: str


class SendResult(BaseModel):
    sent: int
    failed: list[SendFailure]


class EmailTemplateOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    subject: str
    body: str
    lob_id: uuid.UUID | None
    lob_name: str | None
    scope_mode: str
    scope_lob_id: uuid.UUID | None
    scope_filters: dict
    to_contact_ids: list[uuid.UUID]
    cc_contact_ids: list[uuid.UUID]
    created_at: datetime
    updated_at: datetime


class EmailTemplateCreate(BaseModel):
    name: str
    subject: str
    body: str
    scope_mode: str = "lob"
    scope_lob_id: uuid.UUID | None = None
    scope_filters: dict = {}
    to_contact_ids: list[uuid.UUID] = []
    cc_contact_ids: list[uuid.UUID] = []


class EmailTemplateUpdate(BaseModel):
    name: str | None = None
    subject: str | None = None
    body: str | None = None
    scope_mode: str | None = None
    scope_lob_id: uuid.UUID | None = None
    scope_filters: dict | None = None
    to_contact_ids: list[uuid.UUID] | None = None
    cc_contact_ids: list[uuid.UUID] | None = None
