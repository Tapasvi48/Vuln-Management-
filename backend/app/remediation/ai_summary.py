"""One-to-two line summary of a reply via on-prem Ollama JSON mode. Runs only in the
background ingest job (~96s per call). Any failure returns None — the status still applies."""

import logging

from app.config import settings
from app.prioritization.ollama_scorer import chat_json

logger = logging.getLogger(__name__)

_PROMPT = ('You summarize a vulnerability-remediation email reply for a security analyst. '
           'Return JSON {{"summary": "..."}} with one or two plain sentences on what the '
           'contact said about the fix (status, timeline, blockers). Reply:\n\n{body}')


def summarize_reply(body: str) -> str | None:
    if not body or not body.strip():
        return None
    try:
        result = chat_json(settings.ollama_base_url, settings.ai_model, _PROMPT.format(body=body[:4000]))
        return (result.get("summary") or "").strip() or None
    except Exception as exc:  # noqa: BLE001 - best-effort, never fatal
        logger.warning("Reply summary failed: %s: %s", type(exc).__name__, exc)
        return None
