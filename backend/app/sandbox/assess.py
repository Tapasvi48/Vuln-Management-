"""Assess one sandbox vuln row (and a whole batch) with the same scoring primitives as the
main pipeline (app/prioritization/pipeline.py::score_dedup_key), but scoped to a single row
instead of a dedup_key's VulnerabilityGroup set - a sandbox row has no host inventory, no SOP
matching and no grouping, just its own CVE list and node_type.

Assessment is split into two phases so the UI can show progress and so the expensive feed
lookups (CVE resolution + NVD/EPSS/KEV/exploit intel) are done exactly once, on upload, before
AI prioritization is triggered by the user:

  * enrich_row / enrich_batch   - resolve CVEs and fetch feed signals; no AI, no scoring.
  * prioritize_row / prioritize_batch - consult Ollama + the weighted scorer, then pick a
    bucket. Re-uses the signal flags persisted by the enrich phase (feeds aren't re-hit).

assess_row / assess_batch are kept as single-pass conveniences (== enrich + prioritize) for
re-assess and for existing callers/tests that don't need the two-phase split.

host_count is fixed at 1 (one row = one finding, no blast-radius aggregation) and the SOP tier
is not consulted - a sandbox batch is an ad-hoc upload, not part of the tracked estate the SOP
rules are written against.
"""

import logging
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.sandbox import SandboxBatch, SandboxVuln
from app.prioritization import scoring
from app.prioritization.ollama_scorer import score_with_ollama
from app.prioritization.pipeline import (
    DEFAULT_NODE_CRITICALITY,
    Signals,
    _bucket_floor,
    _breakdown_dict,
    _evidence_set,
    _raise_to_floor,
)
from app.sandbox.ai_cve import extract_cves_via_ai
from app.sandbox.enrich import EnrichResult, LiveFeedCache, enrich_cves
from app.sandbox.rocky_resolver import resolve_cves
from app.settings_store import get_ai_config, get_criticality_rules, get_scoring_config

logger = logging.getLogger(__name__)

_SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
    "info": "info",
    "informational": "info",
    "none": "info",
}


def _normalize_severity(s: str | None) -> str:
    if not s:
        return "info"
    return _SEVERITY_MAP.get(s.strip().lower(), "info")


def node_criticality_for_type(rules: dict[str, dict[str, int]], node_type: str | None) -> int:
    weight = rules.get("node_type", {}).get(node_type) if node_type else None
    return weight if weight is not None else DEFAULT_NODE_CRITICALITY


def _copy_enrichment(vuln: SandboxVuln, enr: EnrichResult) -> None:
    """Copy an EnrichResult's feed signals onto the row. Shared by the enrich phase and the
    AI-fallback path so both persist the same set of fields."""
    vuln.max_cvss_v3 = enr.max_cvss_v3
    vuln.cwe_ids = enr.cwe_ids
    vuln.epss_score = enr.epss_score
    vuln.is_kev = enr.is_kev
    vuln.exploit_sources = enr.exploit_sources
    vuln.exploit_links = enr.exploit_links
    # Persist the feed-derived exploitation signals so prioritize_row can rebuild Signals
    # without re-hitting the feeds (the two phases are decoupled on the UI timeline).
    vuln.in_vulncheck_kev = enr.in_vulncheck_kev
    vuln.active_exploitation = enr.active_exploitation
    vuln.nvd_poc = enr.nvd_poc
    vuln.evidence_cve_count = enr.evidence_cve_count
    vuln.cve_evidence = enr.cve_evidence


def enrich_row(db: Session, vuln: SandboxVuln, *, live: LiveFeedCache | None = None) -> None:
    """Phase one: resolve CVEs and fetch feed signals (CVSS/EPSS/KEV/exploit intel) onto the
    row. No AI and no scoring - this is the "fetch CVE + exploit score from feeds" step that
    runs automatically on upload so the user can inspect signals before prioritizing. Does not
    commit; callers own the transaction. A shared LiveFeedCache makes a whole batch's live
    feed lookups happen once instead of once per row."""
    cves, source = resolve_cves(db, vuln.vulnerability_name)
    vuln.cve_list = cves
    vuln.resolution_source = source
    _copy_enrichment(vuln, enrich_cves(db, cves, live=live))


def _signals_from_vuln(vuln: SandboxVuln) -> Signals:
    return Signals(
        is_kev=vuln.is_kev,
        in_vulncheck_kev=vuln.in_vulncheck_kev or False,
        exploit_available=bool(vuln.exploit_sources),
        exploit_sources=vuln.exploit_sources,
        active_exploitation=vuln.active_exploitation or False,
        nvd_poc_available=vuln.nvd_poc or False,
        evidence_cve_count=vuln.evidence_cve_count or 0,
        epss_score=vuln.epss_score,
        cvss_v3=vuln.max_cvss_v3,
    )


def prioritize_row(db: Session, vuln: SandboxVuln, *, live: LiveFeedCache | None = None) -> None:
    """Phase two: consult Ollama and run the weighted scorer against the signals persisted by
    enrich_row. Sets the bucket, risk_score, AI opinion fields (including the numeric
    ai_exploitability_score) and the ai_only flag. Does not commit - callers own the
    transaction. enrich_row + prioritize_row == assess_row."""
    ai_config = get_ai_config(db)
    config = get_scoring_config(db)
    rules = get_criticality_rules(db)

    # Last-resort CVE resolution: when name + RLSA->OSV found nothing, ask the AI to name the
    # CVE(s), then keep only those NVD actually enriches (drops hallucinated ids). On success
    # the row now carries real feed signals and scores like any resolved row.
    if not vuln.cve_list:
        ai_cves = extract_cves_via_ai(vuln.vulnerability_name, ai_config)
        if ai_cves:
            enr = enrich_cves(db, ai_cves, live=live)
            if enr.max_cvss_v3 is not None:
                vuln.cve_list = ai_cves
                vuln.resolution_source = "ai"
                _copy_enrichment(vuln, enr)

    signals = _signals_from_vuln(vuln)

    ai_result = score_with_ollama(
        base_url=ai_config["ollama_base_url"],
        model=ai_config["ai_model"],
        vulnerability_name=vuln.vulnerability_name,
        description=vuln.vulnerability_name,
        solution=vuln.closure_action_plan,
        cve_list=vuln.cve_list,
        cvss_v3=vuln.max_cvss_v3,
        epss_score=vuln.epss_score,
        is_kev=vuln.is_kev,
        node_type=vuln.node_type,
        software_product=None,
        normalized_severity=_normalize_severity(vuln.reporter_severity),
        environment_context=ai_config.get("environment_context", ""),
        # Ground the model on the feed facts the enrich phase already resolved onto this row,
        # instead of asking it to guess whether an exploit exists. Only meaningful once the CVE
        # resolved (cve_list non-empty); an unresolved row has no feed evidence to hand over.
        exploit_available=bool(vuln.exploit_sources) if vuln.cve_list else None,
        exploit_sources=vuln.exploit_sources if vuln.cve_list else None,
        in_vulncheck_kev=vuln.in_vulncheck_kev if vuln.cve_list else None,
        active_exploitation=vuln.active_exploitation if vuln.cve_list else None,
        nvd_poc=vuln.nvd_poc if vuln.cve_list else None,
        cwe_ids=vuln.cwe_ids if vuln.cve_list else None,
        on_error=lambda msg: setattr(vuln, "assess_error", msg),
    )

    vuln.ai_only = not vuln.cve_list

    evidence = _evidence_set(signals, ai_result, True)
    node_crit = node_criticality_for_type(rules, vuln.node_type)

    scored = scoring.compute_score(
        scoring.ScoreInput(
            epss_score=vuln.epss_score,
            cvss_v3=vuln.max_cvss_v3,
            node_criticality=node_crit,
            host_count=1,
            ai_risk_score=(ai_result.risk_score if ai_result else None),
            ai_exploitability_score=(ai_result.exploitability_score if ai_result else None),
            evidence=evidence,
            evidence_cve_count=vuln.evidence_cve_count or 0,
        ),
        weights=config["weights"],
        no_evidence_weights=config["no_evidence_weights"],
        evidence_tiers=config["evidence_tiers"],
        thresholds=config["thresholds"],
        options=config["options"],
    )
    vuln.risk_score = scored.score
    vuln.score_breakdown = _breakdown_dict(scored, evidence_cve_count=vuln.evidence_cve_count or 0)

    base_bucket = ai_result.bucket if ai_result else scored.bucket
    vuln.priority_bucket = _raise_to_floor(base_bucket, _bucket_floor(signals))

    vuln.ai_exploitation_assessment = ai_result.exploitation_assessment if ai_result else None
    vuln.ai_exploitability_score = ai_result.exploitability_score if ai_result else None
    vuln.ai_risk_score = ai_result.risk_score if ai_result else None
    vuln.ai_rationale = ai_result.rationale if ai_result else None




def assess_row(db: Session, vuln: SandboxVuln, *, live: LiveFeedCache | None = None) -> None:
    """Enrich then prioritize one row in a single pass. Does not commit. A shared
    LiveFeedCache makes a whole batch's live feed lookups happen once."""
    enrich_row(db, vuln, live=live)
    prioritize_row(db, vuln, live=live)


def _iter_rows(db: Session, batch_id):
    return db.query(SandboxVuln).filter(SandboxVuln.batch_id == batch_id).all()


def _finalize_failure(db: Session, batch_id: object, exc: BaseException, phase: str) -> None:
    logger.exception("%s failed for batch %r", phase, batch_id)
    db.rollback()
    batch = db.get(SandboxBatch, batch_id)
    if batch is not None:
        batch.status = "failed"
        batch.error_message = f"{type(exc).__name__}: {exc}"
        batch.finished_at = datetime.now(timezone.utc)
        db.commit()


def enrich_batch(db: Session, batch_id) -> None:
    """Phase one over a whole batch: resolve + fetch feeds for every row, committing after each
    row so a crash leaves completed rows persisted and the in-flight status reflects reality.
    Leaves the batch in "ready" so the user can kick off prioritization.

    One LiveFeedCache spans the batch: the bulk exploit feeds refresh once and every live
    per-CVE feed (NVD, EPSS, PoC-in-GitHub, GreyNoise) is queried once per unique CVE, so a
    large upload does not re-download / re-query anything per row. Idempotent: a batch
    interrupted by a worker restart (uvicorn --reload) can be re-run from scratch - done_count
    starts over so a resumed run never over-counts."""
    batch = db.get(SandboxBatch, batch_id)
    if batch is None:
        return
    batch.status = "enriching"
    batch.error_message = None
    batch.done_count = 0
    db.commit()
    live = LiveFeedCache()
    try:
        for vuln in _iter_rows(db, batch_id):
            if db.get(SandboxBatch, batch_id) is None:
                return  # deleted mid-run; stop feeding orphaned work
            try:
                enrich_row(db, vuln, live=live)
            except Exception as exc:  # noqa: BLE001 - one bad row must not abort the batch
                logger.exception("Enrichment failed for sandbox vuln %r", vuln.id)
                vuln.assess_error = str(exc)
            batch.done_count += 1
            db.commit()
        batch.status = "ready"
        db.commit()
    except Exception as exc:  # noqa: BLE001
        _finalize_failure(db, batch_id, exc, "enrich_batch")


def prioritize_batch(db: Session, batch_id) -> None:
    """Phase two over a whole batch: AI-prioritize every (already-enriched) row."""
    batch = db.get(SandboxBatch, batch_id)
    if batch is None:
        return
    batch.status = "prioritizing"
    batch.error_message = None
    batch.done_count = 0
    db.commit()
    live = LiveFeedCache()
    try:
        for vuln in _iter_rows(db, batch_id):
            if db.get(SandboxBatch, batch_id) is None:
                return  # deleted mid-run
            try:
                prioritize_row(db, vuln, live=live)
            except Exception as exc:  # noqa: BLE001 - one bad row must not abort the batch
                logger.exception("Prioritization failed for sandbox vuln %r", vuln.id)
                vuln.assess_error = str(exc)
            batch.done_count += 1
            db.commit()
        batch.status = "done"
        batch.finished_at = datetime.now(timezone.utc)
        db.commit()
    except Exception as exc:  # noqa: BLE001
        _finalize_failure(db, batch_id, exc, "prioritize_batch")


def assess_batch(db: Session, batch_id) -> None:
    """Single-pass convenience: enrich + prioritize every row. Kept for backward compatibility
    with callers/tests that don't need the two-phase split (e.g. re-assess a batch in one go).
    Status flows uploaded -> running -> done."""
    batch = db.get(SandboxBatch, batch_id)
    if batch is None:
        return
    batch.status = "running"
    batch.error_message = None
    batch.done_count = 0
    db.commit()
    live = LiveFeedCache()
    try:
        for vuln in _iter_rows(db, batch_id):
            if db.get(SandboxBatch, batch_id) is None:
                return  # deleted mid-run
            try:
                assess_row(db, vuln, live=live)
            except Exception as exc:  # noqa: BLE001 - one bad row must not abort the batch
                logger.exception("Assessment failed for sandbox vuln %r", vuln.id)
                vuln.assess_error = str(exc)
            batch.done_count += 1
            db.commit()
        batch.status = "done"
        batch.finished_at = datetime.now(timezone.utc)
        db.commit()
    except Exception as exc:  # noqa: BLE001
        _finalize_failure(db, batch_id, exc, "assess_batch")
