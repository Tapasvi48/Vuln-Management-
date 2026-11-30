"""Platform users. Internal staff (admin, analyst, viewer) and external parties (OEM, MSP)
who sign in to a portal limited to the tickets assigned to their organization."""

import uuid
from datetime import datetime

from sqlalchemy import ARRAY, Boolean, DateTime, String, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

ROLES = ("admin", "analyst", "viewer", "oem", "msp")
EXTERNAL_ROLES = ("oem", "msp")
ROLE_LABELS = {"admin": "Admin", "analyst": "Analyst", "viewer": "Viewer", "oem": "OEM", "msp": "MSP"}


class User(Base):
    __tablename__ = "app_user"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="analyst")
    # OEM / MSP name for external users - tickets assigned to this name are theirs.
    organization: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    # Lines of business an internal user is limited to; empty = all.
    lob_scope: Mapped[list] = mapped_column(ARRAY(String), default=list)
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    auth_source: Mapped[str] = mapped_column(String(16), default="local")  # local | ldap
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
