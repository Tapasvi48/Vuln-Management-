import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

# scan_import.status lifecycle: pending -> parsing -> normalizing -> deduping
# -> prioritizing -> complete | failed


class ScanImport(Base):
    __tablename__ = "scan_import"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    # LOB the scan was uploaded into - grouping stamps every resulting VulnerabilityGroup
    # with this LOB (see app/grouping/pipeline.py). Nullable for pre-LOB scans.
    lob_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("line_of_business.id"), nullable=True, index=True
    )
    filename: Mapped[str] = mapped_column(String(512))
    file_format: Mapped[str] = mapped_column(String(32))  # nessus_xml | tenable_csv
    storage_path: Mapped[str] = mapped_column(String(1024))
    status: Mapped[str] = mapped_column(String(32), default="pending")
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    finding_count: Mapped[int] = mapped_column(Integer, default=0)
    # Fine-grained progress during the "prioritizing" stage - see
    # app/prioritization/pipeline.py::prioritize_dedup_keys's progress_cb.
    groups_total: Mapped[int | None] = mapped_column(Integer, nullable=True)
    groups_prioritized: Mapped[int | None] = mapped_column(Integer, nullable=True)
    scan_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
