"""AI-assisted priority scoring for vulnerabilities that don't match an SOP rule.

The model reasons over the scan's own data (description, solution text, CVEs, CVSS, EPSS,
KEV status) plus its training knowledge of the CVE/vulnerability class - it has no live
internet access, so the rationale is judgment, not a fresh exploitation lookup. Deterministic
signals (KEV, EPSS/CVSS thresholds) are computed separately and can only raise the bucket the
model returns, never lower it - see app/prioritization/pipeline.py.
"""

import logging

from anthropic import Anthropic

from app.config import settings

logger = logging.getLogger(__name__)

BUCKETS = ["critical", "high", "medium", "low"]

_TOOL = {
    "name": "report_priority",
    "description": "Report the remediation priority bucket and rationale for a vulnerability.",
    "input_schema": {
        "type": "object",
        "properties": {
            "priority_bucket": {"type": "string", "enum": BUCKETS},
            "rationale": {
                "type": "string",
                "description": (
                    "One short paragraph explaining the bucket - reference exploitation "
                    "signals, CVSS/EPSS, and the affected software."
                ),
            },
        },
        "required": ["priority_bucket", "rationale"],
    },
}

_client: Anthropic | None = None


def _get_client() -> Anthropic | None:
    global _client
    if not settings.anthropic_api_key:
        return None
    if _client is None:
        _client = Anthropic(api_key=settings.anthropic_api_key)
    return _client


def score_with_ai(
    *,
    vulnerability_name: str,
    description: str | None,
    solution: str | None,
    cve_list: list[str],
    cvss_v3: float | None,
    epss_score: float | None,
    is_kev: bool,
    node_type: str,
    software_product: str | None,
) -> tuple[str, str] | None:
    """Returns (priority_bucket, rationale), or None if no API key is configured or the call failed."""
    client = _get_client()
    if client is None:
        return None

    prompt = f"""Assess remediation priority for this vulnerability finding from a Tenable Nessus scan.

Vulnerability: {vulnerability_name}
Affected node type: {node_type}
Software/product: {software_product or "unknown"}
CVE(s): {", ".join(cve_list) or "none"}
CVSS v3 base score: {cvss_v3 if cvss_v3 is not None else "unknown"}
EPSS score: {epss_score if epss_score is not None else "unknown"}
In CISA Known Exploited Vulnerabilities catalog: {"yes" if is_kev else "no"}
Scanner description: {(description or "").strip()[:2000]}
Scanner solution text: {(solution or "").strip()[:1000]}

You do not have live internet access - reason from this data and your training knowledge of
this vulnerability/CVE. Call report_priority with a bucket (critical/high/medium/low) and a
concise rationale. If this is in the KEV catalog the bucket must be at least "high"."""

    try:
        response = client.messages.create(
            model=settings.ai_model,
            max_tokens=500,
            tools=[_TOOL],
            tool_choice={"type": "tool", "name": "report_priority"},
            messages=[{"role": "user", "content": prompt}],
        )
    except Exception:
        logger.exception("AI prioritization call failed for %r", vulnerability_name)
        return None

    for block in response.content:
        if block.type == "tool_use" and block.name == "report_priority":
            bucket = block.input.get("priority_bucket", "medium")
            rationale = block.input.get("rationale", "")
            if bucket not in BUCKETS:
                bucket = "medium"
            return bucket, rationale
    return None
