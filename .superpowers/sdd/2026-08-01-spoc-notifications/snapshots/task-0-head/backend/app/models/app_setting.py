from datetime import datetime

from sqlalchemy import DateTime, String, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class AppSetting(Base):
    """Runtime, admin-editable settings stored as key -> JSONB value.

    Backs the AI Settings UI so the Ollama provider/model/base URL can change without a
    redeploy - read via app/settings_store.py, which falls back to app/config.py defaults.
    Known keys: ai_provider, ai_model, ollama_base_url.
    """

    __tablename__ = "app_setting"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict] = mapped_column(JSONB, default=dict)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
