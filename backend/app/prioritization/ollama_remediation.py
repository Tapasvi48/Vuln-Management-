"""AI-generated remediation guidance for one vulnerability group, via Ollama.

Answers the operator's actual question - "is there a fix for the version I am running, and
what do I do?" - rather than restating the scanner's one-line Solution field.

Offline by design, for now
--------------------------
Ollama has no internet access, so the model reasons from three things: its training
knowledge of the CVE/product, the scanner's own Solution and Description text, and the exact
product + version resolved from the CPE or the mapped inventory. That is enough to say
"upgrade to 2.17.1" for a well-known CVE, and it is honest about not knowing otherwise -
`confidence` and `verify_url_hint` exist precisely so a reader can tell a recalled fact from
a guess and go check it.

`web_context` is the seam for live lookups. When a search integration is added later it
passes fetched vendor-advisory text in through that parameter and flips `sources_used`; no
other part of this module, the API, or the UI has to change. It is deliberately a plain
string rather than a typed advisory object so any provider can fill it.
"""

import json
import logging
from collections.abc import Callable
from dataclasses import asdict, dataclass, field

import httpx

from app.prioritization.ollama_scorer import chat_json

logger = logging.getLogger(__name__)

# Remediation prompts carry the scanner's description + solution text and ask for several
# steps back, so they need more context and more output room than the scoring call.
_TIMEOUT = httpx.Timeout(420.0, connect=10.0)
_NUM_CTX = 8192

FIX_AVAILABILITY = ["fix_available", "mitigation_only", "no_fix_known", "unknown"]
CONFIDENCE_LEVELS = ["high", "medium", "low"]


@dataclass
class RemediationResult:
    """What the UI renders in the Remediation column and the detail drawer."""

    fix_availability: str  # one of FIX_AVAILABILITY
    fixed_version: str | None  # e.g. "2.17.1", or None when not known / not applicable
    summary: str  # one line, shown in the table cell
    steps: list[str] = field(default_factory=list)  # ordered, imperative
    caveats: str | None = None  # rollback risk, service impact, prerequisites
    confidence: str = "low"  # how far to trust the above
    # Where a human should confirm this - a vendor/NVD page name, not a fabricated URL.
    verify_at: str | None = None
    # Which inputs produced this answer. "model_knowledge" and "scanner_solution" today;
    # a live search integration appends its own name here.
    sources_used: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _coerce(value, allowed: list[str], fallback: str) -> str:
    text = str(value or "").strip().lower().replace(" ", "_")
    return text if text in allowed else fallback


def _build_prompt(
    *,
    vulnerability_name: str,
    cve_list: list[str],
    product: str | None,
    version: str | None,
    os_context: str | None,
    node_type: str,
    scanner_description: str | None,
    scanner_solution: str | None,
    host_count: int,
    environment_context: str = "",
    web_context: str = "",
) -> str:
    affected = product or "unknown product"
    if version:
        affected += f" {version}"

    env_note = ""
    if environment_context.strip():
        env_note = f"""
Operating environment (affects HOW a fix is applied, not whether one exists):
{environment_context.strip()}
Call out change-window, redundancy and service-impact constraints that this environment
imposes on the steps - e.g. patching a node pair one side at a time."""

    # The seam described in the module docstring: when present, fetched advisory text
    # outranks recall, and the model is told to say so.
    web_note = ""
    if web_context.strip():
        web_note = f"""
Retrieved vendor/advisory material (authoritative - prefer this over your own recall, and
say so in `verify_at` when you use it):
{web_context.strip()[:6000]}"""
    else:
        web_note = """
You have NO live internet access. Reason only from your training knowledge plus the scanner
text above. If you do not reliably know whether a fix exists for this exact version, say so:
set fix_availability to "unknown" and confidence to "low" rather than inventing a version
number. A confident wrong version number is worse than admitting uncertainty, because an
operator will schedule a change window around it."""

    return f"""You are advising an operations team on how to remediate one vulnerability finding.

Vulnerability: {vulnerability_name}
CVE(s): {", ".join(cve_list) or "none"}
Affected software/version as detected: {affected}
Platform / OS context: {os_context or "unknown"}
Node type: {node_type}
Number of affected hosts: {host_count}
Scanner description: {(scanner_description or "").strip()[:1500]}
Scanner's own solution text: {(scanner_solution or "").strip()[:800]}
{env_note}
{web_note}

Decide fix_availability:
  "fix_available"   - a vendor patch/upgrade exists that resolves this
  "mitigation_only" - no patch, but a configuration change or workaround removes exposure
  "no_fix_known"    - neither a patch nor a workaround is known to you
  "unknown"         - you cannot say for this product/version

IMPORTANT - the scanner's own solution text is evidence, not a suggestion. If it names an
upgrade, a fixed version or a specific configuration change, then a fix DOES exist: set
fix_availability to "fix_available" (or "mitigation_only" if it only describes a workaround)
and copy the version it names into fixed_version. You may not answer "no_fix_known" or
"unknown" for something the scanner has already told you how to fix. Reserve those for the
case where the scanner text is empty or vague AND you do not recognise the vulnerability.

Give `steps` as 2-6 ordered, concrete, imperative actions an engineer can follow -
"Upgrade OpenSSL to 1.0.1g or later on the affected hosts", "Regenerate and reissue the TLS
certificates and private keys exposed while the vulnerable build was running". Do NOT pad
with generic advice like "monitor logs", "follow best practice" or "consult your vendor" -
those are not steps. If the only honest answer is a workaround, say which setting to change.

`fixed_version` is the first release that contains the fix, when you know it - otherwise null.
`caveats` covers rollback risk, service impact, reboot/restart needs, or prerequisites.
`verify_at` names where to confirm this (e.g. "NVD entry for CVE-2014-0160", "Cisco security
advisory for IOS XE Web UI"). Name a source, do NOT invent a URL.
`confidence`: "high" only if you are certain of the fix and version for this exact product.

Respond with ONLY a JSON object of exactly this shape, no prose:
{{"fix_availability": "fix_available|mitigation_only|no_fix_known|unknown", "fixed_version": "string or null", "summary": "one short line naming the fix or its absence", "steps": ["...", "..."], "caveats": "string or null", "confidence": "high|medium|low", "verify_at": "string or null"}}"""


def generate_remediation(
    *,
    base_url: str,
    model: str,
    vulnerability_name: str,
    cve_list: list[str],
    product: str | None = None,
    version: str | None = None,
    os_context: str | None = None,
    node_type: str = "unknown",
    scanner_description: str | None = None,
    scanner_solution: str | None = None,
    host_count: int = 0,
    environment_context: str = "",
    web_context: str = "",
    on_error: Callable[[str], None] | None = None,
) -> RemediationResult | None:
    """One remediation call. Returns None when the model is unreachable or unparseable -
    the caller surfaces that as "not generated" rather than inventing guidance."""
    prompt = _build_prompt(
        vulnerability_name=vulnerability_name,
        cve_list=cve_list,
        product=product,
        version=version,
        os_context=os_context,
        node_type=node_type,
        scanner_description=scanner_description,
        scanner_solution=scanner_solution,
        host_count=host_count,
        environment_context=environment_context,
        web_context=web_context,
    )

    try:
        parsed = chat_json(base_url, model, prompt, timeout=_TIMEOUT, num_ctx=_NUM_CTX)
    except (httpx.HTTPError, json.JSONDecodeError, ValueError) as exc:
        message = f"{type(exc).__name__}: {exc}"
        logger.warning("Remediation generation failed for %s: %s", vulnerability_name, message)
        if on_error is not None:
            on_error(message)
        return None

    steps = parsed.get("steps") or []
    if isinstance(steps, str):  # some models return a newline blob instead of a list
        steps = [line.strip(" -•\t") for line in steps.splitlines() if line.strip()]
    steps = [str(s).strip() for s in steps if str(s).strip()][:8]

    sources = ["model_knowledge"]
    if (scanner_solution or "").strip():
        sources.append("scanner_solution")
    if web_context.strip():
        sources.append("web_search")

    return RemediationResult(
        fix_availability=_coerce(parsed.get("fix_availability"), FIX_AVAILABILITY, "unknown"),
        fixed_version=(str(parsed["fixed_version"]).strip() or None)
        if parsed.get("fixed_version")
        else None,
        summary=str(parsed.get("summary") or "").strip()[:400],
        steps=steps,
        caveats=(str(parsed["caveats"]).strip() or None) if parsed.get("caveats") else None,
        confidence=_coerce(parsed.get("confidence"), CONFIDENCE_LEVELS, "low"),
        verify_at=(str(parsed["verify_at"]).strip() or None) if parsed.get("verify_at") else None,
        sources_used=sources,
    )
