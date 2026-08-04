import uuid
from datetime import datetime

from sqlalchemy import DateTime, String, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class HostAsset(Base):
    """A scanned host, classified by node type / LOB / owner for grouping and dashboards."""

    __tablename__ = "host_asset"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    # host_key = COALESCE(fqdn, netbios_name, ip) - documented simplification,
    # see plan re: IP reuse under DHCP.
    host_key: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    host_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    host_fqdn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    netbios_name: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Feeds vulnerability_group.dedup_key / group_key - see app/grouping/pipeline.py.
    node_type: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    lob: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    owner: Mapped[str | None] = mapped_column(String(255), nullable=True)

    custom_fields: Mapped[dict] = mapped_column(JSONB, default=dict)

    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
