import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

# scope_mode: "lob" = every vulnerability of a LOB (or the whole platform when scope_lob_id
# is None), "filter" = the vulnerability_groups matching scope_filters.


class EmailTemplate(Base):
    """A digest email template: subject/body text plus the vulnerability scope it covers.

    The body supports {{lob}}, {{count}}, {{date}}, {{severity_breakdown}} and {{table}}
    placeholders - see app/notifications/digest.py for rendering.
    """

    __tablename__ = "email_template"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(String(255))
    subject: Mapped[str] = mapped_column(String(512))
    body: Mapped[str] = mapped_column(Text)
    scope_mode: Mapped[str] = mapped_column(String(16), default="lob")
    scope_lob_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("line_of_business.id"), nullable=True
    )
    scope_filters: Mapped[dict] = mapped_column(JSONB, default=dict)
    # Explicit recipients: contact ids addressed on the To line and copied on the Cc line.
    # These replace the old "every contact of the LOB" auto-derivation - a send goes to
    # exactly these contacts. Stored as lists of uuid strings in JSONB.
    to_contact_ids: Mapped[list] = mapped_column(JSONB, default=list)
    cc_contact_ids: Mapped[list] = mapped_column(JSONB, default=list)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
