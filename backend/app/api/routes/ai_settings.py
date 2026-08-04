from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.prioritization.ollama_scorer import list_models
from app.schemas.ai_settings import (
    AiModelsOut,
    AiSettingsOut,
    AiSettingsUpdate,
    AiTestOut,
)
from app.settings_store import get_ai_config, get_ollama_last_error, set_setting

router = APIRouter(prefix="/api/ai", tags=["ai"])

_ALLOWED_KEYS = {"ai_provider", "ai_model", "ollama_base_url", "environment_context"}


def _with_last_error(db: Session) -> dict:
    last_error = get_ollama_last_error(db)
    return {
        "last_error": last_error["message"] if last_error else None,
        "last_error_at": last_error["at"] if last_error else None,
    }


@router.get("/settings", response_model=AiSettingsOut)
def get_ai_settings(db: Session = Depends(get_db)) -> AiSettingsOut:
    return AiSettingsOut(**get_ai_config(db), **_with_last_error(db))


@router.put("/settings", response_model=AiSettingsOut)
def update_ai_settings(
    payload: AiSettingsUpdate, db: Session = Depends(get_db)
) -> AiSettingsOut:
    for key, value in payload.model_dump(exclude_unset=True).items():
        if key in _ALLOWED_KEYS and value is not None:
            set_setting(db, key, value)
    return AiSettingsOut(**get_ai_config(db), **_with_last_error(db))


@router.get("/models", response_model=AiModelsOut)
def get_ai_models(db: Session = Depends(get_db)) -> AiModelsOut:
    base_url = get_ai_config(db)["ollama_base_url"]
    try:
        return AiModelsOut(models=list_models(base_url))
    except Exception as exc:  # noqa: BLE001 - surface connection errors to the UI
        raise HTTPException(
            status_code=502, detail=f"Could not reach Ollama at {base_url}: {exc}"
        )


@router.post("/test", response_model=AiTestOut)
def test_ai_connection(db: Session = Depends(get_db)) -> AiTestOut:
    base_url = get_ai_config(db)["ollama_base_url"]
    try:
        models = list_models(base_url)
        return AiTestOut(
            ok=True,
            detail=f"Connected to Ollama at {base_url}.",
            model_count=len(models),
        )
    except Exception as exc:  # noqa: BLE001
        return AiTestOut(ok=False, detail=f"Could not reach Ollama at {base_url}: {exc}")
