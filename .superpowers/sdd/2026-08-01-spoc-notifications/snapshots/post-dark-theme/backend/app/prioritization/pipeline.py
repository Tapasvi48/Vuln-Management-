"""Orchestrates per-dedup_key prioritization: gather signals -> weighted deterministic score
-> exploit-evidence floor -> SOP adjustment. Runs once per scan import, after grouping - see
app/ingestion/pipeline.py.

Every group gets a deterministic 0-100 `risk_score` from app/prioritization/scoring.py, built
from admin-configurable weights over six signals (exploit evidence, node criticality, EPSS,
CVSS, AI judgment, blast radius). That score decides the bucket, and because it needs no LLM
call it is always available - the model is an input to the score, not the decider.

priority_source, i.e. what actually set the bucket:
  * "sop_adjusted"   - an SOP rule matched and moved the computed bucket (bounded by
                        options["sop_max_bucket_shift"]). The signals still did the ranking;
                        the rule expressed your house policy on top. Tagged "sop" for the UI.
  * "sop"            - legacy terminal override, only when options["sop_mode"] == "override":
                        the rule sets the bucket outright and no other signal is consulted.
  * "public_exploit" - a named feed (CISA KEV, VulnCheck KEV, ExploitDB/Metasploit PoC,
                        GreyNoise active exploitation) confirmed exploitation and its floor
                        raised the bucket above what the weighted score produced.
  * "weighted_score" - the weighted score alone placed it, with the LLM's risk score folded in
                        as one weighted signal.
  * "heuristic"      - the weighted score placed it with no LLM input available (Ollama down),
                        so the AI signal contributed nothing.

The exploit floor is retained as a safety net independent of the weights: no weight
configuration, however skewed, can drop an actively-exploited CVE below "critical" or a
KEV/PoC-confirmed one below "high". CVSS and EPSS never floor anything - they are weighted
signals only, because neither predicts real-world exploitation well enough to be a gate.
"""

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.config import settings
from app.models.finding import NormalizedFinding, RawFinding
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance
from app.prioritization.epss_client import get_epss_scores
from app.prioritization.exploit_intel import get_exploit_intel
from app.prioritization.kev_client import get_kev_cve_set
from app.prioritization import scoring
from app.prioritization.ollama_scorer import BUCKETS, score_with_ollama
from app.prioritization.sop_matcher import find_matching_sop_rule
from app.settings_store import (
    OLLAMA_LAST_ERROR_KEY,
    REPRIORITIZE_PROGRESS_KEY,
    clear_prioritization_cancel,
    get_ai_config,
    get_node_type_criticality,
    get_prioritization_tiers,
    get_reprioritize_progress,
    get_scoring_config,
    is_prioritization_cancelled,
    set_setting,
)

logger = logging.getLogger(__name__)

_BUCKET_RANK = {bucket: rank for rank, bucket in enumerate(BUCKETS)}  # critical=0 ... low=3

TAG_EXPLOITED = "exploited_in_wild"  # CISA KEV
TAG_VULNCHECK_KEV = "vulncheck_kev"
TAG_EXPLOIT_AVAILABLE = "exploit_available"  # ExploitDB / Metasploit PoC exists
TAG_ACTIVE_EXPLOITATION = "active_internet_exploitation"  # GreyNoise
TAG_HIGH_EPSS = "high_epss_score"
TAG_HIGH_CVSS = "high_cvss_score"
TAG_LLM_EXPLOITED = "llm_suspected_exploited"
TAG_LLM_POC = "llm_suspected_poc"
# An SOP rule touched this group. In "adjust" mode the rule shifted the computed bucket rather
# than replacing it, so the tag is what the UI highlights on - priority_source says which.
TAG_SOP = "sop"


@dataclass
class Signals:
    """All exploitation/severity signals gathered for one dedup_key's CVE set."""

    is_kev: bool = False
    in_vulncheck_kev: bool = False
    exploit_available: bool = False
    exploit_sources: list[str] | None = None
    active_exploitation: bool = False
    epss_score: float | None = None
    cvss_v3: float | None = None

    @property
    def has_feed_exploitation(self) -> bool:
        """True if any external feed (not the LLM) evidences exploitation/PoC."""
        return (
            self.is_kev
            or self.in_vulncheck_kev
            or self.exploit_available
            or self.active_exploitation
        )


def _bucket_floor(signals: Signals) -> str | None:
    """Only confirmed exploit evidence floors a bucket. CVSS/EPSS are informational only -
    see the module docstring - so a high score alone never forces an escalation here."""
    if signals.active_exploitation:
        return "critical"
    if signals.is_kev or signals.in_vulncheck_kev or signals.exploit_available:
        return "high"
    return None


def _raise_to_floor(bucket: str, floor: str | None) -> str:
    if floor is None or _BUCKET_RANK[floor] >= _BUCKET_RANK[bucket]:
        return bucket
    return floor


def _tags_for(signals: Signals) -> list[str]:
    tags = []
    if signals.is_kev:
        tags.append(TAG_EXPLOITED)
    if signals.in_vulncheck_kev:
        tags.append(TAG_VULNCHECK_KEV)
    if signals.exploit_available:
        tags.append(TAG_EXPLOIT_AVAILABLE)
    if signals.active_exploitation:
        tags.append(TAG_ACTIVE_EXPLOITATION)
    if signals.epss_score is not None and signals.epss_score >= settings.epss_threshold:
        tags.append(TAG_HIGH_EPSS)
    if signals.cvss_v3 is not None and signals.cvss_v3 >= settings.cvss_threshold:
        tags.append(TAG_HIGH_CVSS)
    return tags


def _joined_instances_query(db: Session, group_ids: list):
    return (
        db.query(RawFinding)
        .join(NormalizedFinding, NormalizedFinding.raw_finding_id == RawFinding.id)
        .join(
            VulnerabilityGroupInstance,
            VulnerabilityGroupInstance.normalized_finding_id == NormalizedFinding.id,
        )
        .filter(VulnerabilityGroupInstance.vulnerability_group_id.in_(group_ids))
    )


def _collect_plugin_ids(db: Session, group_ids: list) -> set[str]:
    return {row.plugin_id for row in _joined_instances_query(db, group_ids).all()}


def _representative_raw_finding(db: Session, group_ids: list) -> RawFinding | None:
    return (
        _joined_instances_query(db, group_ids)
        .order_by(RawFinding.cvss_v3_score.desc().nullslast())
        .first()
    )


def _record_ollama_error(db: Session, message: str) -> None:
    """Persists the last Ollama failure so it's visible in AI Settings, not just server logs."""
    set_setting(
        db,
        OLLAMA_LAST_ERROR_KEY,
        {"message": message, "at": datetime.now(timezone.utc).isoformat()},
    )


@dataclass
class ScoreResult:
    """Everything prioritize_dedup_keys writes onto a dedup_key's groups. Returned, not
    persisted, by score_dedup_key - callers decide whether to apply it (a real reprioritize)
    or just show it (a preview)."""

    epss_score: float | None
    is_kev: bool
    tags: list[str]
    exploit_sources: list[str]
    exploit_links: dict[str, list[str]]
    priority_bucket: str
    priority_source: str
    priority_rationale: str
    sop_rule_id: object | None  # uuid.UUID | None
    ai_risk_score: int | None = None
    # Deterministic weighted score and the per-signal contributions behind it - see
    # app/prioritization/scoring.py. Always populated (no LLM required).
    risk_score: float | None = None
    score_breakdown: dict | None = None


_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def _evidence_set(
    signals: Signals, ai_result, public_exploit_enabled: bool
) -> set[str]:
    """Maps gathered signals onto the evidence tier keys the weighted scorer understands.

    Feed evidence is only admitted when the public_exploit tier is enabled; the model's own
    exploitation opinion is always admitted, since it belongs to the AI tier and is deliberately
    scored far below a confirmed feed (see scoring.DEFAULT_EVIDENCE_TIERS).
    """
    evidence: set[str] = set()
    if public_exploit_enabled:
        if signals.active_exploitation:
            evidence.add("active_exploitation")
        if signals.is_kev:
            evidence.add("cisa_kev")
        if signals.in_vulncheck_kev:
            evidence.add("vulncheck_kev")
        if signals.exploit_available:
            evidence.add("public_poc")
    if ai_result is not None:
        if ai_result.exploitation_assessment == "known_exploited":
            evidence.add("llm_known_exploited")
        elif ai_result.exploitation_assessment == "poc_or_exploit_likely":
            evidence.add("llm_poc_likely")
    return evidence


def _breakdown_dict(scored: scoring.ScoreBreakdown) -> dict:
    """JSONB-safe form of a ScoreBreakdown, as persisted on the group and shown in the UI."""
    return {
        "score": scored.score,
        "bucket": scored.bucket,
        "evidence_tier": scored.evidence_tier,
        "evidence_strength": round(scored.evidence_strength, 3),
        "contributions": [
            {
                "key": c.key,
                "label": c.label,
                "weight": round(c.weight, 2),
                "normalized": round(c.normalized, 4),
                "points": round(c.points, 2),
                "detail": c.detail,
            }
            for c in scored.contributions
        ],
    }


def _build_rationale(
    *,
    scored: scoring.ScoreBreakdown,
    score_bucket: str,
    final_bucket: str,
    rule,
    sop_moved: bool,
    floor_moved: bool,
    confirmed_sources: list[str],
    exploit_links: dict[str, list[str]],
    ai_result,
) -> str:
    """Human-readable "why this bucket", naming the signals that actually carried the score.

    Ordered so the decisive fact comes first: an exploit floor or an SOP shift is what an
    analyst needs to see before the arithmetic that preceded it.
    """
    parts: list[str] = []

    if floor_moved:
        note = f"Exploit evidence floors this at {final_bucket}: {', '.join(confirmed_sources)}."
        sample_links = [url for src in confirmed_sources for url in exploit_links.get(src, [])][:3]
        if sample_links:
            note += f" See: {', '.join(sample_links)}."
        parts.append(note)
    elif sop_moved and rule is not None:
        parts.append(
            f"SOP rule moved this from {score_bucket} to {final_bucket}. {rule.rationale}".strip()
        )
    elif rule is not None:
        parts.append(f"SOP rule matched and agrees with the computed {final_bucket}.")

    top = sorted(
        (c for c in scored.contributions if c.points > 0), key=lambda c: c.points, reverse=True
    )[:3]
    if top:
        drivers = ", ".join(f"{c.label} {c.points:.0f}pt ({c.detail})" for c in top)
        parts.append(f"Weighted score {scored.score:.0f}/100 - top drivers: {drivers}.")
    else:
        parts.append(f"Weighted score {scored.score:.0f}/100 - no signal contributed.")

    if scored.evidence_tier is None:
        parts.append("No public exploit or PoC is known for this vulnerability.")

    if ai_result is not None and ai_result.rationale:
        parts.append(ai_result.rationale)
    elif ai_result is None:
        parts.append("(AI scoring unavailable - the AI signal contributed nothing.)")

    return " ".join(parts)


def score_dedup_key(
    db: Session,
    groups: list[VulnerabilityGroup],
    ai_config: dict[str, str],
    tiers: dict[str, bool] | None = None,
    scoring_config: dict | None = None,
    criticality_weights: dict[str, int] | None = None,
) -> ScoreResult:
    """Computes (but does not persist) the weighted prioritization for one dedup_key, given the
    VulnerabilityGroup rows that share it. `groups` must be non-empty. See the module docstring
    for how priority_source is decided.

    tiers (see app/settings_store.py::get_prioritization_tiers) lets an admin turn a tier off
    entirely: a disabled tier is never checked/never wins. Exploit-feed signals (KEV/EPSS/
    exploit_sources) are still computed and shown as tags even when the "public_exploit" tier is
    disabled - disabling it only stops them from flooring the bucket.

    scoring_config and criticality_weights are read once per run by prioritize_dedup_keys and
    passed down; they are fetched here only when a caller (a preview, a test run) scores a
    single dedup_key on its own.
    """
    tiers = tiers or {"sop": True, "public_exploit": True, "ai_reasoning": True}
    config = scoring_config if scoring_config is not None else get_scoring_config(db)
    criticality_weights = (
        criticality_weights if criticality_weights is not None else get_node_type_criticality(db)
    )
    options = config["options"]
    group_ids = [g.id for g in groups]
    cve_list = sorted({cve for g in groups for cve in g.cve_list})
    plugin_ids = _collect_plugin_ids(db, group_ids)
    representative = _representative_raw_finding(db, group_ids)

    vulnerability_name = groups[0].vulnerability_name
    software_product = groups[0].software_product
    node_type = groups[0].node_type
    max_cvss_v3 = max(
        (g.max_cvss_v3 for g in groups if g.max_cvss_v3 is not None), default=None
    )
    # The scanner's own worst-case severity across every group sharing this dedup_key - given
    # to the LLM as its anchor point (see app/prioritization/ollama_scorer.py).
    normalized_severity = max(
        (g.max_severity for g in groups), key=lambda s: _SEVERITY_ORDER.index(s) if s in _SEVERITY_ORDER else 0
    )

    rule = (
        find_matching_sop_rule(
            db,
            vulnerability_name=vulnerability_name,
            software_product=software_product,
            cve_list=cve_list,
            plugin_ids=plugin_ids,
        )
        if tiers.get("sop", True)
        else None
    )

    epss_scores = get_epss_scores(db, cve_list) if cve_list else {}
    epss_score = max((score for score, _ in epss_scores.values()), default=None)
    # Percentile is what the weighted score ranks on - raw EPSS is too skewed to separate
    # findings (see app/prioritization/scoring.py). Kept alongside the raw score, which is what
    # the group row and the high_epss tag still display.
    epss_percentile = max(
        (pct for _, pct in epss_scores.values() if pct is not None), default=None
    )
    kev_set = get_kev_cve_set(db)
    is_kev = any(cve.upper() in kev_set for cve in cve_list)

    intel = get_exploit_intel(db, cve_list) if cve_list else {}
    exploit_sources = sorted({s for i in intel.values() for s in i.exploit_sources})
    signals = Signals(
        is_kev=is_kev,
        in_vulncheck_kev=any(i.in_vulncheck_kev for i in intel.values()),
        exploit_available=any(i.exploit_available for i in intel.values()),
        exploit_sources=exploit_sources,
        active_exploitation=any(i.active_exploitation for i in intel.values()),
        epss_score=epss_score,
        cvss_v3=max_cvss_v3,
    )

    tags = _tags_for(signals)
    public_exploit_enabled = tiers.get("public_exploit", True)
    floor = _bucket_floor(signals) if public_exploit_enabled else None
    has_feed_exploitation = signals.has_feed_exploitation and public_exploit_enabled

    # Every named source of confirmed exploit evidence, not just the bulk PoC feeds -
    # persisted on the group so the UI can say exactly which source(s) justify escalation.
    confirmed_sources = sorted(
        set(exploit_sources)
        | ({"cisa_kev"} if is_kev else set())
        | ({"vulncheck_kev"} if signals.in_vulncheck_kev else set())
        | ({"greynoise_active_exploitation"} if signals.active_exploitation else set())
    )

    # Merge per-source exploit URLs across every CVE in this dedup_key, plus a universal
    # NVD reference link per CVE - available even when no scanner-specific link exists,
    # and needs no extra network call since it's just a well-known URL pattern.
    exploit_links: dict[str, list[str]] = {}
    for i in intel.values():
        for src, urls in i.exploit_links.items():
            bucket_urls = exploit_links.setdefault(src, [])
            for url in urls:
                if url not in bucket_urls:
                    bucket_urls.append(url)
    if cve_list:
        exploit_links["nvd"] = [f"https://nvd.nist.gov/vuln/detail/{cve}" for cve in cve_list]

    # Blast radius across every group sharing this dedup_key: the same vulnerability on the same
    # node type in two LOBs is two rows but one remediation job, so the host counts add.
    host_count = sum(g.host_count or 0 for g in groups)
    node_criticality = criticality_weights.get(node_type)

    sop_rule_id = rule.id if rule is not None else None
    ai_risk_score: int | None = None
    risk_score: float | None = None
    breakdown: dict | None = None

    if rule is not None and options["sop_mode"] == "override":
        # Legacy terminal behaviour, retained behind the "override" option: the rule decides the
        # bucket and no signal is consulted. Nothing is scored, so risk_score stays null.
        bucket = rule.priority_bucket
        rationale = rule.rationale
        source = "sop"
        tags.append(TAG_SOP)
    else:
        # Always ask the LLM for remediation-relevant colour, even when a feed already confirms
        # exploitation - it contributes one weighted signal and its rationale text, and it never
        # overrides a feed-confirmed floor.
        ai_result = (
            score_with_ollama(
                base_url=ai_config["ollama_base_url"],
                model=ai_config["ai_model"],
                vulnerability_name=vulnerability_name,
                description=representative.description if representative else None,
                solution=representative.solution if representative else None,
                cve_list=cve_list,
                cvss_v3=max_cvss_v3,
                epss_score=epss_score,
                is_kev=is_kev,
                node_type=node_type,
                software_product=software_product,
                normalized_severity=normalized_severity,
                on_error=lambda msg: _record_ollama_error(db, msg),
            )
            if tiers.get("ai_reasoning", True)
            else None
        )
        if ai_result is not None:
            ai_risk_score = ai_result.risk_score

        evidence = _evidence_set(signals, ai_result, public_exploit_enabled)
        if "llm_known_exploited" in evidence:
            tags.append(TAG_LLM_EXPLOITED)
        elif "llm_poc_likely" in evidence:
            tags.append(TAG_LLM_POC)

        scored = scoring.compute_score(
            scoring.ScoreInput(
                epss_score=epss_score,
                epss_percentile=epss_percentile,
                cvss_v3=max_cvss_v3,
                node_criticality=node_criticality,
                host_count=host_count,
                ai_risk_score=ai_risk_score,
                evidence=evidence,
            ),
            weights=config["weights"],
            no_evidence_weights=config["no_evidence_weights"],
            evidence_tiers=config["evidence_tiers"],
            thresholds=config["thresholds"],
            options=options,
        )
        risk_score = scored.score
        breakdown = _breakdown_dict(scored)
        score_bucket = scored.bucket
        bucket = score_bucket

        # SOP adjusts the computed bucket rather than replacing it, bounded by
        # sop_max_bucket_shift so a mis-scoped rule cannot move a finding across the whole range.
        sop_moved = False
        if rule is not None:
            bucket = scoring.clamp_bucket_shift(
                bucket, rule.priority_bucket, int(options["sop_max_bucket_shift"])
            )
            sop_moved = bucket != score_bucket
            tags.append(TAG_SOP)

        # The exploit floor is applied LAST so it always wins: no weight configuration and no
        # SOP rule can bury an actively-exploited or KEV-confirmed vulnerability.
        floored = _raise_to_floor(bucket, floor)
        floor_moved = floored != bucket
        bucket = floored

        if floor_moved:
            source = "public_exploit"
        elif sop_moved:
            source = "sop_adjusted"
        elif ai_result is not None:
            source = "weighted_score"
        else:
            source = "heuristic"

        rationale = _build_rationale(
            scored=scored,
            score_bucket=score_bucket,
            final_bucket=bucket,
            rule=rule,
            sop_moved=sop_moved,
            floor_moved=floor_moved,
            confirmed_sources=confirmed_sources,
            exploit_links=exploit_links,
            ai_result=ai_result,
        )

    return ScoreResult(
        epss_score=epss_score,
        is_kev=is_kev,
        tags=tags,
        exploit_sources=confirmed_sources,
        exploit_links=exploit_links,
        priority_bucket=bucket,
        priority_source=source,
        priority_rationale=rationale,
        sop_rule_id=sop_rule_id,
        ai_risk_score=ai_risk_score,
        risk_score=risk_score,
        score_breakdown=breakdown,
    )


def _apply_score_result(group: VulnerabilityGroup, result: ScoreResult) -> None:
    group.epss_score = result.epss_score
    group.is_kev = result.is_kev
    group.tags = result.tags
    group.ai_risk_score = result.ai_risk_score
    group.risk_score = result.risk_score
    group.score_breakdown = result.score_breakdown or {}
    group.exploit_sources = result.exploit_sources
    group.exploit_links = result.exploit_links
    group.priority_bucket = result.priority_bucket
    group.priority_source = result.priority_source
    group.priority_rationale = result.priority_rationale
    group.sop_rule_id = result.sop_rule_id


def prioritize_dedup_keys(
    db: Session,
    dedup_keys: set[str],
    progress_cb: Callable[[int, int], None] | None = None,
) -> bool:
    """Scores every VulnerabilityGroup sharing each dedup_key, writing the same
    priority/tags onto all of them (they represent one vulnerability across LOBs/owners).

    progress_cb, when given, is called (done_count, total_count) after each dedup_key is
    scored - used by run_ingestion (and the global reprioritize job) to show live "N of M
    groups prioritized" progress.

    Checks the cooperative cancel flag (app/settings_store.py::is_prioritization_cancelled)
    once per dedup_key so a long run can be stopped from the UI - see
    app/api/routes/vulnerability_groups.py's /reprioritize/stop. Returns False if stopped
    early, True if it ran to completion.
    """
    ai_config = get_ai_config(db)
    tiers = get_prioritization_tiers(db)
    # Read once per run, not once per dedup_key: a 7k-group reprioritize would otherwise issue
    # 14k redundant settings queries, and a mid-run weight change would score the first half of
    # the estate differently from the second.
    scoring_config = get_scoring_config(db)
    criticality_weights = get_node_type_criticality(db)
    total = len(dedup_keys)
    for done, dedup_key in enumerate(dedup_keys, start=1):
        if is_prioritization_cancelled(db):
            logger.info("Prioritization cancelled after %d/%d dedup_key(s)", done - 1, total)
            return False

        groups = (
            db.query(VulnerabilityGroup)
            .filter(VulnerabilityGroup.dedup_key == dedup_key)
            .all()
        )
        if groups:
            result = score_dedup_key(
                db,
                groups,
                ai_config,
                tiers=tiers,
                scoring_config=scoring_config,
                criticality_weights=criticality_weights,
            )
            for group in groups:
                _apply_score_result(group, result)
            db.commit()

        if progress_cb is not None:
            progress_cb(done, total)

    logger.info("Prioritized %d dedup_key(s)", len(dedup_keys))
    return True


def run_reprioritize_all(session_factory: Callable[[], Session]) -> None:
    """Re-runs prioritization for every existing VulnerabilityGroup, in the background.

    Unlike a dedup-fields "Rebuild groups" run, this only touches priority_bucket/source/
    rationale/tags/exploit_*  - group identity (dedup_key/group_key) and admin-set
    status/solution_status are untouched. Progress is tracked in AppSetting (same pattern as
    ollama_last_error) so the frontend can poll it - see app/api/routes/vulnerability_groups.py.
    """
    db: Session = session_factory()
    try:
        # A stale cancel from a previous run must not block this new one.
        clear_prioritization_cancel(db)

        dedup_keys = {
            row[0] for row in db.query(VulnerabilityGroup.dedup_key).distinct().all()
        }
        started_at = datetime.now(timezone.utc).isoformat()
        set_setting(
            db,
            REPRIORITIZE_PROGRESS_KEY,
            {"status": "running", "total": len(dedup_keys), "done": 0, "started_at": started_at},
        )

        def _on_progress(done: int, total: int) -> None:
            set_setting(
                db,
                REPRIORITIZE_PROGRESS_KEY,
                {"status": "running", "total": total, "done": done, "started_at": started_at},
            )

        completed = prioritize_dedup_keys(db, dedup_keys, progress_cb=_on_progress)

        set_setting(
            db,
            REPRIORITIZE_PROGRESS_KEY,
            {
                "status": "complete" if completed else "cancelled",
                "total": len(dedup_keys),
                "done": len(dedup_keys) if completed else get_reprioritize_progress(db).get("done", 0),
                "started_at": started_at,
                "finished_at": datetime.now(timezone.utc).isoformat(),
            },
        )
    except Exception:
        logger.exception("run_reprioritize_all failed")
        set_setting(db, REPRIORITIZE_PROGRESS_KEY, {"status": "failed"})
    finally:
        db.close()
