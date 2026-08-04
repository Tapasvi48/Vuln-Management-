import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, String, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class ContactType(Base):
    """A configurable label a contact can carry - e.g. "OEM", "SPOC", "Account Manager".

    `scope` mirrors the settings-screen semantics: a "lob" type can be attached to any
    line of business, an "oem" type is meant for vendor-side people. `is_builtin` rows
    ship with the platform and cannot be deleted; anything else is user-created.
    """

    __tablename__ = "contact_type"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    label: Mapped[str] = mapped_column(String(128), nullable=False)
    scope: Mapped[str] = mapped_column(String(16), default="lob")
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
