"""AI batch ranking of already-prioritized vulnerability groups via Ollama.

Bucketing (see pipeline.py) answers "how urgent is this vulnerability in isolation?";
ranking answers "of these N, which do we remediate first?". The whole batch goes to the
model in ONE call so it can weigh the items against each other, using the environment
signals a per-item score can't trade off: coverage (how many hosts carry the finding) and
the admin-assigned node-type criticality weight, alongside bucket, exploit evidence and
the per-item AI risk score.

If Ollama is unreachable or returns garbage, a deterministic fallback ordering is used
(bucket tier, then coverage x criticality, then AI risk score) and rank_source says
"heuristic" so the UI can tell the difference.
"""

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass

import httpx

from app.prioritization.ollama_scorer import BUCKETS, chat_json

logger = logging.getLogger(__name__)

_BUCKET_RANK = {bucket: rank for rank, bucket in enumerate(BUCKETS)}  # critical=0 ... low=3

# One call ranks the whole batch (up to ~100 items), so give it far more room than the
# per-item scorer - both prompt size and the ranked-output length grow with the batch.
_TIMEOUT = httpx.Timeout(600.0, connect=10.0)


@dataclass
class RankItem:
    """Everything the ranker knows about one already-scored group."""

    group_id: str
    vulnerability_name: str
    priority_bucket: str
    priority_source: str
    max_severity: str
    host_count: int
    node_type: str
    criticality_weight: int | None
    ai_risk_score: int | None
    exploit_sources: list[str]
    is_kev: bool
    epss_score: float | None


@dataclass
class RankResult:
    order: list[str]  # group_ids, most urgent first
    rationales: dict[str, str]  # group_id -> why it landed where it did
    source: str  # "ai" | "heuristic"


def _fallback_order(items: list[RankItem]) -> list[str]:
    """Deterministic ordering when the AI is unavailable: bucket tier first, then
    blast radius scaled by node criticality, then the per-item AI risk score."""

    def sort_key(item: RankItem):
        weight = item.criticality_weight if item.criticality_weight is not None else 1
        return (
            _BUCKET_RANK.get(item.priority_bucket, 99),
            -(item.host_count * max(weight, 1)),
            -(item.ai_risk_score if item.ai_risk_score is not None else -1),
        )

    return [item.group_id for item in sorted(items, key=sort_key)]


def _fallback_rationale(item: RankItem) -> str:
    weight = item.criticality_weight
    return (
        f"Heuristic order (AI ranking unavailable): bucket={item.priority_bucket}, "
        f"coverage={item.host_count} host(s), node criticality="
        f"{weight if weight is not None else 'unweighted'}, "
        f"AI risk score={item.ai_risk_score if item.ai_risk_score is not None else 'n/a'}."
    )


def _build_prompt(items: list[RankItem], environment_context: str = "") -> str:
    lines = []
    for item in items:
        lines.append(
            json.dumps(
                {
                    "group_id": item.group_id,
                    "vulnerability": item.vulnerability_name,
                    "priority_bucket": item.priority_bucket,
                    "bucket_decided_by": item.priority_source,
                    "scanner_severity": item.max_severity,
                    "coverage_host_count": item.host_count,
                    "node_type": item.node_type,
                    "node_criticality_weight_1_to_10": item.criticality_weight,
                    "ai_risk_score_0_to_100": item.ai_risk_score,
                    "confirmed_exploit_sources": item.exploit_sources,
                    "in_cisa_kev": item.is_kev,
                    "epss_score": item.epss_score,
                }
            )
        )
    batch = "\n".join(lines)
    environment_note = ""
    if environment_context and environment_context.strip():
        environment_note = f"""
The environment being defended is a {environment_context.strip()}. Factor that into tie-breaks
and within-bucket ordering: a vulnerability on core/customer-facing network elements, one that
is actively exploited, or one that is more exploitable specifically in this kind of network
(signaling, routing/switching, network management, subscriber-facing services) should rank
ahead of an equivalent finding in a generic office network. Say so explicitly in the reason
when this is what moved an item - do not rank everything up; only findings that genuinely hit
telco-relevant exposure or blast radius earn the boost."""
    return f"""You are ranking a batch of ALREADY-PRIORITIZED vulnerability findings for a
remediation team. Each has a priority bucket (critical/high/medium/low) decided earlier by
SOP rules, public exploit evidence, or AI assessment. Your job now is the REMEDIATION ORDER:
rank all of them from most urgent (rank 1) to least urgent, deciding what gets fixed first.
{environment_note}

One JSON object per line, one per finding:
{batch}

How to rank:
- The priority bucket is the strongest signal: a "critical" almost always outranks a "high",
  and so on. Break ties - and decide order WITHIN a bucket - using the environment signals:
  * coverage_host_count: how many hosts carry this finding (bigger blast radius = fix sooner)
  * node_criticality_weight_1_to_10: admin-assigned importance of the node type this sits on
    (10 = most critical infrastructure; null = the admin has not weighted this node type)
  * ai_risk_score_0_to_100: the earlier per-finding fine-grained risk estimate
  * confirmed_exploit_sources / in_cisa_kev / epss_score: exploitation evidence
- Weigh coverage against criticality with judgment: a medium-risk finding on 40 hosts of a
  criticality-9 node type can reasonably outrank a similar one on 2 low-criticality hosts.
  You MAY let an exceptional combination of coverage + criticality + exploitation evidence
  move an item above a neighbour from the next bucket up, but say so explicitly in its reason.
- Every finding must appear exactly once. Use the exact group_id values given.

For each item give a one-sentence reason naming the concrete signals that placed it there
(e.g. "widest coverage in the batch (38 hosts) on criticality-8 database nodes").

Respond with ONLY a JSON object of exactly this shape, no prose:
{{"ranking": [{{"group_id": "...", "reason": "..."}}, ...]}}
The "ranking" array must be in final order, most urgent first, containing every group_id."""


def rank_with_ollama(
    *,
    base_url: str,
    model: str,
    items: list[RankItem],
    environment_context: str = "",
    on_error: Callable[[str], None] | None = None,
) -> RankResult:
    """Always returns a complete RankResult: AI order when Ollama cooperates, deterministic
    fallback otherwise. Model output is validated - unknown ids are dropped, duplicates keep
    their first position, and any ids the model forgot are appended in fallback order."""
    fallback = _fallback_order(items)
    items_by_id = {item.group_id: item for item in items}

    if not base_url or not model or not items:
        if on_error is not None and items:
            on_error("Ollama base URL or model not configured")
        return RankResult(
            order=fallback,
            rationales={gid: _fallback_rationale(items_by_id[gid]) for gid in fallback},
            source="heuristic",
        )

    try:
        # ~120 tokens per item line plus instructions and the ranked JSON echo back out -
        # size the context to the batch so a 100-item run isn't silently truncated.
        num_ctx = min(32768, max(8192, len(items) * 240 + 2048))
        parsed = chat_json(
            base_url,
            model,
            _build_prompt(items, environment_context=environment_context),
            timeout=_TIMEOUT,
            num_ctx=num_ctx,
        )
        ranking = parsed.get("ranking", [])
        if not isinstance(ranking, list):
            raise ValueError("'ranking' is not a list")
    except Exception as exc:
        logger.exception("Ollama batch ranking call failed")
        if on_error is not None:
            on_error(f"{type(exc).__name__}: {exc}"[:500])
        return RankResult(
            order=fallback,
            rationales={gid: _fallback_rationale(items_by_id[gid]) for gid in fallback},
            source="heuristic",
        )

    order: list[str] = []
    rationales: dict[str, str] = {}
    for entry in ranking:
        if not isinstance(entry, dict):
            continue
        gid = str(entry.get("group_id", "")).strip()
        if gid in items_by_id and gid not in rationales:
            order.append(gid)
            rationales[gid] = str(entry.get("reason", "")).strip() or "(no reason given)"

    # Anything the model dropped still has to appear - append in fallback order.
    for gid in fallback:
        if gid not in rationales:
            order.append(gid)
            rationales[gid] = _fallback_rationale(items_by_id[gid]) + " (AI omitted this item.)"

    return RankResult(order=order, rationales=rationales, source="ai")
