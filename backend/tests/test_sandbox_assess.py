import uuid

from app.models.sandbox import SandboxBatch, SandboxVuln
from app.sandbox import assess as az


class _AiResult:
    bucket = "high"
    rationale = "Model says risky."
    exploitation_assessment = "poc_or_exploit_likely"
    risk_score = 70
    exploitability_score = 70


def _patch_common(monkeypatch, *, cves, is_kev=False, active=False):
    monkeypatch.setattr(az, "resolve_cves", lambda db, name: (cves, "osv" if cves else "unresolved"))
    monkeypatch.setattr(az, "enrich_cves", lambda db, c, **k: az.EnrichResult(
        max_cvss_v3=9.8 if c else None, epss_score=0.9 if c else None, is_kev=is_kev,
        exploit_sources=(["exploitdb"] if c else []),
        exploit_links=({"exploitdb": ["u"]} if c else {}), active_exploitation=active))
    monkeypatch.setattr(az, "score_with_ollama", lambda **k: _AiResult())


def test_kev_row_floored_to_high(db, monkeypatch):
    _patch_common(monkeypatch, cves=["CVE-2024-1"], is_kev=True)
    b = SandboxBatch(name="t")
    db.add(b)
    db.flush()
    v = SandboxVuln(batch_id=b.id, node_type="database", vulnerability_name="RLSA-2024:1",
                    reporter_severity="High")
    db.add(v)
    db.flush()
    az.assess_row(db, v)
    assert v.cve_list == ["CVE-2024-1"] and v.is_kev is True
    assert v.priority_bucket in ("high", "critical")
    assert v.ai_exploitation_assessment == "poc_or_exploit_likely"
    assert v.exploit_links.get("exploitdb") == ["u"]
    assert v.ai_only is False and v.risk_score is not None


def test_active_exploitation_floored_critical(db, monkeypatch):
    _patch_common(monkeypatch, cves=["CVE-2024-2"], active=True)
    b = SandboxBatch(name="t")
    db.add(b)
    db.flush()
    v = SandboxVuln(batch_id=b.id, node_type="web", vulnerability_name="CVE-2024-2")
    db.add(v)
    db.flush()
    az.assess_row(db, v)
    assert v.priority_bucket == "critical"


def test_unresolved_is_ai_only(db, monkeypatch):
    _patch_common(monkeypatch, cves=[])
    b = SandboxBatch(name="t")
    db.add(b)
    db.flush()
    v = SandboxVuln(batch_id=b.id, node_type="web", vulnerability_name="RLSA-9999:9")
    db.add(v)
    db.flush()
    az.assess_row(db, v)
    assert v.ai_only is True and v.resolution_source == "unresolved"
    assert v.priority_bucket is not None


def test_batch_progress(db, monkeypatch):
    _patch_common(monkeypatch, cves=["CVE-2024-3"])
    b = SandboxBatch(name="t", total=2)
    db.add(b)
    db.flush()
    for name in ("CVE-2024-3", "CVE-2024-3"):
        db.add(SandboxVuln(batch_id=b.id, node_type="web", vulnerability_name=name))
    db.commit()
    az.assess_batch(db, b.id)
    db.refresh(b)
    assert b.status == "done" and b.done_count == 2


def test_enrich_row_persists_signals_without_ai(db, monkeypatch):
    _patch_common(monkeypatch, cves=["CVE-2024-1"], active=True)
    b = SandboxBatch(name="t")
    db.add(b)
    db.flush()
    v = SandboxVuln(batch_id=b.id, node_type="web", vulnerability_name="CVE-2024-1")
    db.add(v)
    db.flush()

    az.enrich_row(db, v)

    # Phase one populates the feed columns only - no AI opinion yet.
    assert v.cve_list == ["CVE-2024-1"]
    assert v.resolution_source == "osv"
    assert v.max_cvss_v3 == 9.8 and v.epss_score == 0.9
    assert v.active_exploitation is True and v.in_vulncheck_kev is False
    assert v.priority_bucket is None and v.ai_exploitability_score is None


def test_prioritize_row_uses_persisted_signals_and_ai_score(db, monkeypatch):
    _patch_common(monkeypatch, cves=["CVE-2024-1"], is_kev=True)
    b = SandboxBatch(name="t")
    db.add(b)
    db.flush()
    v = SandboxVuln(batch_id=b.id, node_type="database", vulnerability_name="CVE-2024-1",
                    reporter_severity="High")
    db.add(v)
    db.flush()

    az.enrich_row(db, v)
    # Drop the in-memory enrichment result entirely - prioritize_row must work from stored cols.
    az.prioritize_row(db, v)

    assert v.priority_bucket in ("high", "critical")  # KEV feeds the floor
    assert v.ai_exploitability_score == 70
    assert v.ai_risk_score == 70
    assert v.ai_exploitation_assessment == "poc_or_exploit_likely"
    assert v.risk_score is not None


def test_prioritize_batch_advances_status(db, monkeypatch):
    _patch_common(monkeypatch, cves=["CVE-2024-9"])
    b = SandboxBatch(name="t", total=2)
    db.add(b)
    db.flush()
    for name in ("CVE-2024-9", "CVE-2024-9"):
        row = SandboxVuln(batch_id=b.id, node_type="web", vulnerability_name=name)
        db.add(row)
    db.commit()

    az.enrich_batch(db, b.id)
    db.refresh(b)
    assert b.status == "ready" and b.done_count == 2

    az.prioritize_batch(db, b.id)
    db.refresh(b)
    assert b.status == "done" and b.done_count == 2
    rows = db.query(SandboxVuln).filter(SandboxVuln.batch_id == b.id).all()
    assert all(r.ai_exploitability_score == 70 for r in rows)
