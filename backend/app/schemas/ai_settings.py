from pydantic import BaseModel


class AiSettingsOut(BaseModel):
    ai_provider: str
    ai_model: str
    ollama_base_url: str
    environment_context: str = (
        "Telecommunications (telco) network operator environment"
    )
    last_error: str | None = None
    last_error_at: str | None = None


class AiSettingsUpdate(BaseModel):
    ai_provider: str | None = None
    ai_model: str | None = None
    ollama_base_url: str | None = None
    environment_context: str | None = None


class AiModelsOut(BaseModel):
    models: list[str]


class AiTestOut(BaseModel):
    ok: bool
    detail: str
    model_count: int = 0
