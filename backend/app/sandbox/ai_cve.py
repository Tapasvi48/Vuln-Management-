"""Last-resort CVE extraction from a vulnerability/advisory/risk name via on-prem Ollama.

Used only when the deterministic path (CVE-in-name, then RLSA->OSV) resolves nothing. The
model has no live internet, so it only helps for names it knows from training (well-known
named bugs, common advisories). Anything it returns is treated as a *candidate*: the caller
validates each CVE against NVD and keeps only ones that actually enrich, so a hallucinated id
is dropped rather than displayed. Best-effort - any failure returns an empty list.
"""

import logging
import re

from app.prioritization.ollama_scorer import chat_json

logger = logging.getLogger(__name__)

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")

_PROMPT = (
    "You map a vulnerability finding name to its CVE identifier(s). Return JSON "
    '{{"cves": ["CVE-YYYY-NNNNN", ...]}} listing only CVE ids you are confident this finding '
    "refers to, based on your own knowledge. If you are not sure, return an empty list - do "
    "not guess or invent ids. Finding name:\n\n{name}"
)


def extract_cves_via_ai(name: str, ai_config: dict) -> list[str]:
    if not name or not name.strip():
        return []
    try:
        result = chat_json(
            ai_config["ollama_base_url"], ai_config["ai_model"], _PROMPT.format(name=name[:500])
        )
    except Exception as exc:  # noqa: BLE001 - best-effort, never fatal
        logger.warning("AI CVE extraction failed for %r: %s", name[:80], exc)
        return []
    out: list[str] = []
    for value in result.get("cves") or []:
        if isinstance(value, str):
            cve = value.strip().upper()
            if _CVE_RE.match(cve) and cve not in out:
                out.append(cve)
    return out
