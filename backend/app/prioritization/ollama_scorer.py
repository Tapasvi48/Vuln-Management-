"""On-prem AI priority scoring via Ollama (replaces the former Anthropic scorer).

The model reasons over the scan's own data (description, solution text, CVEs, CVSS, EPSS,
KEV status) plus its training knowledge of the CVE/vulnerability class - it has no live
internet access, so the rationale is judgment, not a fresh exploitation lookup. Deterministic
signals (KEV, EPSS/CVSS thresholds) are computed separately and can only raise the bucket the
model returns, never lower it - see app/prioritization/pipeline.py.

Uses Ollama's JSON mode (`format: "json"`) rather than tool-calling, since JSON mode is
supported across every Ollama model while tool support is model-dependent.
"""

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass

import httpx

logger = logging.getLogger(__name__)

BUCKETS = ["critical", "high", "medium", "low"]
# What the model believes about real-world exploitation, from its own knowledge. Only used
# when the deterministic feeds (KEV/VulnCheck/ExploitDB/GreyNoise) have nothing for the CVE.
EXPLOITATION_ASSESSMENTS = [
    "known_exploited",
    "poc_or_exploit_likely",
    "no_known_exploit",
    "unknown",
]

# Numeric "how likely can this be exploited" (0-100). The model is asked for it directly; if it
# omits the field we fall back to a value aligned with its categorical exploitation_assessment so
# the score is always populated rather than silently null.
_EXPLOITABILITY_FALLBACK = {
    "known_exploited": 90.0,
    "poc_or_exploit_likely": 70.0,
    "no_known_exploit": 30.0,
    "unknown": 50.0,
}

# A single llama3.1:8b scoring call measured ~96s on the on-prem host, so 120s left almost
# no headroom - longer descriptions were timing out into the heuristic fallback.
_TIMEOUT = httpx.Timeout(300.0, connect=10.0)

# Keep the model loaded between the sequential per-vulnerability calls of a batch run;
# reloading an 8B model per call would add cold-start latency to every single item.
KEEP_ALIVE = "30m"


def chat_json(
    base_url: str,
    model: str,
    prompt: str,
    timeout: httpx.Timeout | None = None,
    num_ctx: int = 4096,
    capture: dict | None = None,
) -> dict:
    """One Ollama JSON-mode chat call with a single retry - a slow local model near its
    timeout produces transient ReadTimeouts, and one retry rescues most of them without
    masking a genuinely down server. Raises the last exception if both attempts fail.

    `capture`, when given, is filled with `{options, raw_content, elapsed_ms, attempts}` on the
    successful attempt - used by the trace tool to show exactly what the model was sent and
    returned. It never affects the call itself."""
    import time

    options = {"temperature": 0, "num_ctx": num_ctx}
    last_exc: Exception | None = None
    for attempt in (1, 2):
        started = time.monotonic()
        try:
            response = httpx.post(
                f"{base_url.rstrip('/')}/api/chat",
                json={
                    "model": model,
                    "messages": [{"role": "user", "content": prompt}],
                    "format": "json",
                    "stream": False,
                    "keep_alive": KEEP_ALIVE,
                    # Ollama's default context window (~2048 tokens) silently truncates
                    # longer prompts - the scorer's description-heavy prompt and the
                    # ranker's 50-100 item batches both need explicit headroom.
                    "options": options,
                },
                timeout=timeout or _TIMEOUT,
            )
            response.raise_for_status()
            content = response.json().get("message", {}).get("content", "")
            parsed = json.loads(content)
            elapsed = time.monotonic() - started
            logger.info("Ollama call ok in %.1fs (attempt %d)", elapsed, attempt)
            if capture is not None:
                capture.update(
                    options=options,
                    raw_content=content,
                    elapsed_ms=round(elapsed * 1000, 1),
                    attempts=attempt,
                )
            return parsed
        except Exception as exc:  # noqa: BLE001 - every failure mode should trigger the retry
            last_exc = exc
            logger.warning(
                "Ollama call attempt %d failed after %.1fs: %s: %s",
                attempt,
                time.monotonic() - started,
                type(exc).__name__,
                exc,
            )
    raise last_exc  # type: ignore[misc]


@dataclass
class AiResult:
    bucket: str
    rationale: str
    exploitation_assessment: str = "unknown"
    # Fine-grained 0-100 estimate, independent of the coarse 4-value bucket - used to rank
    # groups within the same bucket (see app/prioritization/pipeline.py ranking).
    risk_score: int = 50
    # 0-100 likelihood the model believes this is exploitable in practice. The categorical
    # exploitation_assessment above is its coarse form; the sandbox surfaces this number as the
    # AI exploitability score.
    exploitability_score: float | None = None


def _build_prompt(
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
    normalized_severity: str,
    environment_context: str = "",
) -> str:
    environment_note = ""
    if environment_context and environment_context.strip():
        environment_note = f"""
Operating environment (factor this into exploitability and impact):
{environment_context.strip()}

Consider how this specific finding plays out there - e.g. whether the affected component sits
on customer-facing services or core network elements, whether the same weakness is present
across many network nodes, and how a compromise or outage cascades. When the vulnerability is
especially relevant to this environment, say so explicitly in the rationale and reflect it in
the bucket / risk_score. Do not inflate every finding - this context only justifies a higher
priority for findings that genuinely hit telco-relevant exposure or blast radius."""

    return f"""Assess remediation priority for this vulnerability finding from a Tenable scan.

Vulnerability: {vulnerability_name}
Scanner severity: {normalized_severity}
Affected node type: {node_type}
Software/product: {software_product or "unknown"}
CVE(s): {", ".join(cve_list) or "none"}
CVSS v3 base score (context only, see below): {cvss_v3 if cvss_v3 is not None else "unknown"}
EPSS score (context only, see below): {epss_score if epss_score is not None else "unknown"}
In CISA Known Exploited Vulnerabilities catalog: {"yes" if is_kev else "no"}
Scanner description: {(description or "").strip()[:2000]}
Scanner solution text: {(solution or "").strip()[:1000]}
{environment_note}

You do not have live internet access - reason from this data and your training knowledge of
this vulnerability/CVE. If this is in the KEV catalog the bucket must be at least "high".

Use the scanner severity ({normalized_severity}) as your starting point. Only move away from
it for a specific, articulable reason tied to this exact finding - not a generic "an attacker
could learn something" or "this could be used for reconnaissance." Pure information-gathering
findings - ping sweeps, traceroute, service/OS/protocol-version detection and fingerprinting,
banner grabs, "patch assessment not available" notices - are informational by nature and
should stay low/medium even though they technically reveal something to an attacker. Reserve
"high"/"critical" for findings with a concrete exploitation path: a real vulnerability (not
just a detection/info plugin), a specific attack the scanner or your knowledge identifies, or
CVE(s) you know to be seriously exploitable. Do not default to "high" to be safe - marking
everything high defeats the purpose of prioritization and makes it useless for triage.

The one deliberate exception: some finding classes are severe despite low scanner severity or
no CVE - specifically, prompt-injection, jailbreak, or agent/tool-permission flaws in
LLM/AI-adjacent software. Only invoke this exception when the finding is actually about that
kind of software/flaw, not as general license to escalate.

CVSS and EPSS are context, not the decision - do not set the bucket just because CVSS or EPSS
is high, and do not lower it just because they're low or missing.

Also judge, from your training knowledge alone, whether this vulnerability is exploited in the
wild or has a public exploit/PoC - this is a best-effort opinion used only when external feeds
have no data. Use exploitation_assessment:
  "known_exploited"       - you believe it is actively exploited in the wild
  "poc_or_exploit_likely" - a public exploit/PoC very likely exists
  "no_known_exploit"      - you are not aware of any exploit
  "unknown"               - not enough basis to say

Also give a risk_score from 0-100: a finer-grained severity estimate than the 4-value bucket,
used to rank findings within the same bucket (e.g. two "medium" findings, one a 35 and one a
55). Roughly: 0-24 informational/negligible, 25-49 low, 50-69 medium, 70-89 high, 90-100
critical - it should be consistent with your bucket choice, not contradict it.

Your rationale must always explain your reasoning about real-world exploitability and impact
(not just restate CVSS/EPSS). If exploitation_assessment is "no_known_exploit" or "unknown",
the rationale must explicitly say no public exploit is known AND justify, in your own words,
why you still chose this bucket (or explain why it's appropriately low).

Finally, give an exploitability_score from 0-100: your independent estimate, based on your own
training knowledge, of how likely this specific finding is to be practically exploitable right
now by an attacker (concrete path to remote code / data exposure / foothold), holding scanner
severity constant. 90+ means you believe weaponized exploitation is available or trivial; 70s
means a public exploit/PoC plausibly exists or the path is easy; 30s means exploitable only
with unusual conditions or not known; near 0 means effectively unexploitable as found. If you
have no basis, return 50. This is the model's exploitability opinion, used only when external
feeds have nothing, and is deliberately scored below confirmed feed evidence downstream.

Respond with ONLY a JSON object of exactly this shape, no prose:
{{"priority_bucket": "critical|high|medium|low", "risk_score": 0, "exploitation_assessment": "known_exploited|poc_or_exploit_likely|no_known_exploit|unknown", "exploitability_score": 0, "rationale": "one short paragraph, per the rules above"}}"""


def score_with_ollama(
    *,
    base_url: str,
    model: str,
    vulnerability_name: str,
    description: str | None,
    solution: str | None,
    cve_list: list[str],
    cvss_v3: float | None,
    epss_score: float | None,
    is_kev: bool,
    node_type: str,
    software_product: str | None,
    normalized_severity: str = "info",
    environment_context: str = "",
    on_error: Callable[[str], None] | None = None,
    on_trace: Callable[[dict], None] | None = None,
) -> AiResult | None:
    """Returns an AiResult, or None if Ollama is unreachable/unparsable.

    on_error, when given, is called with a short human-readable failure message before
    returning None - used by the caller to surface "Ollama is down" to the UI instead of it
    only ever showing up in server logs.

    on_trace, when given, is called on a successful call with the exact prompt, model,
    base_url, request options, raw response text and elapsed time - used by the Prioritization
    Scoring Trace tool to show what the model was actually sent and returned.
    """
    if not base_url or not model:
        if on_error is not None:
            on_error("Ollama base URL or model not configured")
        return None

    prompt = _build_prompt(
        vulnerability_name=vulnerability_name,
        description=description,
        solution=solution,
        cve_list=cve_list,
        cvss_v3=cvss_v3,
        epss_score=epss_score,
        is_kev=is_kev,
        node_type=node_type,
        software_product=software_product,
        normalized_severity=normalized_severity,
        environment_context=environment_context,
    )

    capture: dict = {}
    try:
        parsed = chat_json(base_url, model, prompt, capture=capture)
    except Exception as exc:
        logger.exception("Ollama prioritization call failed for %r", vulnerability_name)
        if on_error is not None:
            on_error(f"{type(exc).__name__}: {exc}"[:500])
        return None

    if on_trace is not None:
        on_trace(
            {
                "prompt": prompt,
                "model": model,
                "base_url": base_url,
                "options": capture.get("options"),
                "raw_response": capture.get("raw_content"),
                "elapsed_ms": capture.get("elapsed_ms"),
                "attempts": capture.get("attempts"),
                "parsed": parsed,
            }
        )

    bucket = str(parsed.get("priority_bucket", "medium")).strip().lower()
    rationale = str(parsed.get("rationale", "")).strip()
    assessment = str(parsed.get("exploitation_assessment", "unknown")).strip().lower()
    if bucket not in BUCKETS:
        bucket = "medium"
    if assessment not in EXPLOITATION_ASSESSMENTS:
        assessment = "unknown"
    try:
        risk_score = max(0, min(100, int(parsed.get("risk_score", 50))))
    except (TypeError, ValueError):
        risk_score = 50
    try:
        exploitability_score = float(parsed.get("exploitability_score"))
        exploitability_score = max(0.0, min(100.0, exploitability_score))
    except (TypeError, ValueError):
        exploitability_score = None
    if exploitability_score is None:
        exploitability_score = _EXPLOITABILITY_FALLBACK.get(assessment, 50.0)
    return AiResult(
        bucket=bucket,
        rationale=rationale,
        exploitation_assessment=assessment,
        risk_score=risk_score,
        exploitability_score=exploitability_score,
    )


def list_models(base_url: str) -> list[str]:
    """Installed model tags from the Ollama server (GET /api/tags)."""
    response = httpx.get(f"{base_url.rstrip('/')}/api/tags", timeout=httpx.Timeout(10.0))
    response.raise_for_status()
    return [m.get("name", "") for m in response.json().get("models", []) if m.get("name")]
