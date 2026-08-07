import uuid

from app.models.sandbox import SandboxBatch, SandboxVuln
from app.sandbox import assess as az
from app.sandbox import rocky_resolver as rr


class _Resp:
    status_code = 200

    def __init__(self, body):
        self._body = body

    def raise_for_status(self):
        return None

    def json(self):
        return self._body


def test_osv_lookup_reads_upstream(monkeypatch):
    # Rocky advisories put the CVE in `upstream`, not `aliases` (aliases is null).
    body = {"aliases": None, "upstream": ["CVE-2025-4802"], "related": None}
    monkeypatch.setattr(rr.httpx, "get", lambda url, timeout=20: _Resp(body))
    assert rr._osv_lookup("RLSA-2025:8686") == ["CVE-2025-4802"]


def test_osv_lookup_merges_and_dedupes_fields(monkeypatch):
    body = {"aliases": ["CVE-2025-1"], "upstream": ["CVE-2025-1", "CVE-2025-2"], "related": ["GHSA-x"]}
    monkeypatch.setattr(rr.httpx, "get", lambda url, timeout=20: _Resp(body))
    assert rr._osv_lookup("RLSA-2025:1") == ["CVE-2025-1", "CVE-2025-2"]


class _AiResult:
    bucket = "high"
    rationale = "r"
    exploitation_assessment = "poc_or_exploit_likely"
    exploitability_score = 60.0
    risk_score = 70


def _row(db):
    b = SandboxBatch(name="t")
    db.add(b)
    db.flush()
    v = SandboxVuln(batch_id=b.id, node_type="web",
                    vulnerability_name="RockyLinux 8 : glibc (RLSA-2025:8686)")
    db.add(v)
    db.flush()
    return v


def test_ai_fallback_accepts_nvd_validated_cve(db, monkeypatch):
    monkeypatch.setattr(az, "resolve_cves", lambda db, name: ([], "unresolved"))
    monkeypatch.setattr(az, "extract_cves_via_ai", lambda name, cfg: ["CVE-2025-4802"])
    # enrich yields a CVSS for the AI-suggested CVE -> NVD confirms it -> accepted.
    monkeypatch.setattr(az, "enrich_cves",
                        lambda db, c, **k: az.EnrichResult(max_cvss_v3=7.8) if c else az.EnrichResult())
    monkeypatch.setattr(az, "score_with_ollama", lambda **k: _AiResult())
    v = _row(db)
    az.assess_row(db, v)
    assert v.cve_list == ["CVE-2025-4802"]
    assert v.resolution_source == "ai"
    assert v.max_cvss_v3 == 7.8
    assert v.ai_only is False


def test_ai_fallback_drops_hallucinated_cve(db, monkeypatch):
    monkeypatch.setattr(az, "resolve_cves", lambda db, name: ([], "unresolved"))
    monkeypatch.setattr(az, "extract_cves_via_ai", lambda name, cfg: ["CVE-9999-99999"])
    # enrich yields no CVSS -> NVD doesn't confirm -> dropped, stays unresolved/AI-only.
    monkeypatch.setattr(az, "enrich_cves", lambda db, c, **k: az.EnrichResult())
    monkeypatch.setattr(az, "score_with_ollama", lambda **k: _AiResult())
    v = _row(db)
    az.assess_row(db, v)
    assert v.cve_list == []
    assert v.resolution_source == "unresolved"
    assert v.ai_only is True
