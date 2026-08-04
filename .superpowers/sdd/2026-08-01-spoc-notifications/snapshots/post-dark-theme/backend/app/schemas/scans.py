import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class ScanImportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    lob_id: uuid.UUID | None
    filename: str
    file_format: str
    status: str
    error_message: str | None
    finding_count: int
    groups_total: int | None = None
    groups_prioritized: int | None = None
    uploaded_at: datetime
