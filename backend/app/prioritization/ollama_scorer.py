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


def _exploit_intel_block(
    *,
    exploit_available: bool | None,
    exploit_sources: list[str] | None,
    is_kev: bool,
    in_vulncheck_kev: bool | None,
    active_exploitation: bool | None,
    nvd_poc: bool | None,
    cwe_ids: list[str] | None,
    epss_percentile: float | None,
) -> str:
    """A block of feed-confirmed exploit facts to hand the model, or "" when the caller did not
    look any up (exploit_available is None). When present, these are authoritative lookups from
    the platform's threat-intel feeds - the model is told to trust them over its own recollection.

    The three tiers are kept distinct so the model never treats a proof-of-concept as a
    weaponized public exploit or as evidence of in-the-wild exploitation:
      * exploited in the wild  - CISA KEV, VulnCheck KEV, GreyNoise (strongest)
      * weaponized exploit     - Metasploit / ExploitDB (ready to run)
      * proof-of-concept       - Nuclei, GitHub, trickest, Sploitus, AttackerKB (weakest)
    classify_sources is the single source of truth for which named source is which."""
    if exploit_available is None:
        return ""

    # Imported lazily so this pure LLM client carries no import-time dependency on the feed code.
    from app.prioritization.exploit_intel import classify_sources

    classified = classify_sources(exploit_sources)
    weaponized, poc = classified["weaponized"], classified["poc"]

    in_the_wild = bool(is_kev or in_vulncheck_kev or active_exploitation)
    wild_srcs = ", ".join(
        s for s, on in (("CISA KEV", is_kev), ("VulnCheck KEV", in_vulncheck_kev),
                        ("GreyNoise active exploitation", active_exploitation)) if on
    )

    def line(label: str, on: bool, srcs: str = "") -> str:
        return f"- {label}: " + ("yes" + (f" ({srcs})" if srcs else "") if on else "no")

    lines = [
        "",
        "Confirmed exploit intelligence (already looked up for you from the platform's live "
        "threat-intel feeds - CISA KEV, VulnCheck KEV, GreyNoise, ExploitDB, Metasploit, Nuclei, "
        "PoC-in-GitHub, trickest, Sploitus, AttackerKB, NVD/CIRCL references. Treat these as "
        "ground truth, more reliable than your own recollection. A proof-of-concept is NOT the "
        "same as a weaponized public exploit, which is NOT the same as exploitation in the wild):",
        line("Exploited in the wild", in_the_wild, wild_srcs),
        line("Weaponized public exploit available (Metasploit/ExploitDB)", bool(weaponized), ", ".join(weaponized)),
        line("Proof-of-concept available", bool(poc), ", ".join(poc)),
        line("Weak exploit/PoC reference on record (NVD/CIRCL)", bool(nvd_poc)),
    ]
    if cwe_ids:
        lines.append(f"- Weakness type(s) (CWE): {', '.join(cwe_ids)}")
    if epss_percentile is not None:
        lines.append(f"- EPSS percentile (rank vs all CVEs): {epss_percentile:.2f}")
    return "\n".join(lines)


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
    exploit_available: bool | None = None,
    exploit_sources: list[str] | None = None,
    in_vulncheck_kev: bool | None = None,
    active_exploitation: bool | None = None,
    nvd_poc: bool | None = None,
    cwe_ids: list[str] | None = None,
    epss_percentile: float | None = None,
) -> str:
    intel_block = _exploit_intel_block(
        exploit_available=exploit_available,
        exploit_sources=exploit_sources,
        is_kev=is_kev,
        in_vulncheck_kev=in_vulncheck_kev,
        active_exploitation=active_exploitation,
        nvd_poc=nvd_poc,
        cwe_ids=cwe_ids,
        epss_percentile=epss_percentile,
    )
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
{intel_block}
{environment_note}

Reason from the data above and your training knowledge of this vulnerability/CVE. If this is in
the KEV catalog the bucket must be at least "high".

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

Report whether this vulnerability is exploited in the wild or has a public exploit/PoC. When a
"Confirmed exploit intelligence" block is present above, it is an authoritative feed lookup -
base your answer on it, do not contradict it or fall back to a guess. Only reason from your own
training knowledge for a fact the feeds could not determine (shown as "unknown" or when no block
is present).

Hard rule when the block is present: do NOT claim a public exploit or in-the-wild exploitation
exists unless the block says so. If it reports "Weaponized public exploit available: no", your
rationale must not assert that public exploits exist - at most a proof-of-concept, and only if
the block lists one. Judge the ACTUAL CVE(s) named above; never infer exploitation from the
finding's title or product name (an advisory named after one product often bundles unrelated
CVEs). Use exploitation_assessment:
  "known_exploited"       - actively exploited in the wild (feeds say active exploitation, or,
                            absent a block, you believe so)
  "poc_or_exploit_likely" - a public exploit/PoC exists (feeds confirm one, or you believe one
                            very likely exists)
  "no_known_exploit"      - the feeds found none and you are aware of none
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
have no basis, return 50. When the "Confirmed exploit intelligence" block above reports active
exploitation or an available public exploit/PoC, the score must reflect that (90+ for confirmed
active exploitation, 70+ for a confirmed public exploit/PoC) - do not argue a confirmed finding
down. This score is used only when external feeds have nothing, and is deliberately scored below
confirmed feed evidence downstream.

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
    exploit_available: bool | None = None,
    exploit_sources: list[str] | None = None,
    in_vulncheck_kev: bool | None = None,
    active_exploitation: bool | None = None,
    nvd_poc: bool | None = None,
    cwe_ids: list[str] | None = None,
    epss_percentile: float | None = None,
    on_error: Callable[[str], None] | None = None,
    on_trace: Callable[[dict], None] | None = None,
) -> AiResult | None:
    """Returns an AiResult, or None if Ollama is unreachable/unparsable.

    The exploit_* / nvd_poc / cwe_ids / epss_percentile args, when provided, are the feed-
    confirmed facts the caller already looked up; they are rendered into the prompt as
    authoritative "Confirmed exploit intelligence" so the model grounds its exploitation
    assessment on real evidence instead of guessing. Omit them (the default) to keep the
    original guess-from-training-knowledge behaviour.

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
        exploit_available=exploit_available,
        exploit_sources=exploit_sources,
        in_vulncheck_kev=in_vulncheck_kev,
        active_exploitation=active_exploitation,
        nvd_poc=nvd_poc,
        cwe_ids=cwe_ids,
        epss_percentile=epss_percentile,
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
