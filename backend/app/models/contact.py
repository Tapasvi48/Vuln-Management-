import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

# scope_mode: "lob" = every vulnerability of the contact's LOB (or the whole platform when
# scope_lob_id is None), "filter" = the vulnerability_groups matching scope_filters.


class Contact(Base):
    """A person who should receive vulnerability digests.

    `lob_id` is the contact's home line of business - None means an admin/global contact.
    The scope_* trio is the same representation EmailTemplate uses, so a contact can be
    targeted at a subset of a LOB's groups (e.g. only the owner's own servers).
    """

    __tablename__ = "contact"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(String(255))
    email: Mapped[str] = mapped_column(String(255))
    role: Mapped[str | None] = mapped_column(String(64), nullable=True)
    contact_type_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("contact_type.id"), nullable=True
    )
    lob_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("line_of_business.id"), nullable=True, index=True
    )
    scope_mode: Mapped[str] = mapped_column(String(16), default="lob")
    scope_lob_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("line_of_business.id"), nullable=True
    )
    scope_filters: Mapped[dict] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
