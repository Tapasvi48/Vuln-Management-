from app.sandbox import enrich as en


def test_empty_cves():
    r = en.enrich_cves(None, [])
    assert r.max_cvss_v3 is None and r.epss_score is None and r.is_kev is False
    assert r.exploit_sources == [] and r.exploit_links == {}


def test_aggregates(monkeypatch):
    class _Enr:
        def __init__(self, cvss, cwes):
            self.cvss_v3_score = cvss
            self.cwe_ids = cwes

    class _Intel:
        def __init__(self, sources, links, vk, act, nvd=False):
            self.exploit_sources = sources
            self.exploit_links = links
            self.in_vulncheck_kev = vk
            self.active_exploitation = act
            self.exploit_available = bool(sources)
            self.nvd_poc = nvd

        @property
        def has_evidence(self):
            return bool(self.exploit_sources or self.in_vulncheck_kev or self.active_exploitation or self.nvd_poc)

    monkeypatch.setattr(en, "get_cve_enrichment", lambda db, cves, **k: {
        "CVE-1": _Enr(7.5, ["CWE-79"]), "CVE-2": _Enr(9.8, ["CWE-89"])})
    monkeypatch.setattr(en, "get_epss_scores", lambda db, cves, **k: {"CVE-1": (0.2, 0.8), "CVE-2": (0.9, 0.99)})
    monkeypatch.setattr(en, "get_exploit_intel", lambda db, cves, **k: {
        "CVE-1": _Intel(["exploitdb"], {"exploitdb": ["u1"]}, False, False),
        "CVE-2": _Intel(["metasploit"], {"metasploit": ["u2"]}, True, True, nvd=True)})
    monkeypatch.setattr(en, "_is_kev", lambda db, cves: True)
    monkeypatch.setattr(en, "_kev_matched", lambda db, cves: {"CVE-1", "CVE-2"})
    r = en.enrich_cves(object(), ["CVE-1", "CVE-2"])
    assert r.max_cvss_v3 == 9.8 and r.epss_score == 0.9 and r.is_kev is True
    assert set(r.exploit_sources) == {"exploitdb", "metasploit"} and r.active_exploitation is True
    assert set(r.cwe_ids) == {"CWE-79", "CWE-89"}
    assert r.nvd_poc is True
    assert r.evidence_cve_count == 2  # both CVEs carry evidence (KEV + feeds)


def test_live_cache_deduplicates_batch_lookups(monkeypatch):
    """A shared LiveFeedCache must query each live feed once per unique CVE for the whole
    batch, and refresh the bulk exploit feeds once - the fix for batches that looked stuck
    because every row re-downloaded feeds and re-hit rate-limited NVD."""
    calls = {"enrichment": 0, "epss": 0, "intel": 0}
    refresh_bulk_values: list[bool] = []

    class _Enr:
        cvss_v3_score = 7.5
        cwe_ids = ["CWE-79"]

    class _Intel:
        exploit_sources = []
        exploit_links = {}
        in_vulncheck_kev = False
        active_exploitation = False
        nvd_poc = False

        @property
        def has_evidence(self):
            return False

    def _cve_enrichment(db, cves, **k):
        calls["enrichment"] += 1
        return {c: _Enr() for c in cves}

    def _epss(db, cves, **k):
        calls["epss"] += 1
        return {c: (0.5, 0.9) for c in cves}

    def _intel(db, cves, **k):
        calls["intel"] += 1
        refresh_bulk_values.append(k.get("refresh_bulk"))
        return {c: _Intel() for c in cves}

    monkeypatch.setattr(en, "get_cve_enrichment", _cve_enrichment)
    monkeypatch.setattr(en, "get_epss_scores", _epss)
    monkeypatch.setattr(en, "get_exploit_intel", _intel)
    monkeypatch.setattr(en, "_is_kev", lambda db, cves: False)
    monkeypatch.setattr(en, "_kev_matched", lambda db, cves: set())

    live = en.LiveFeedCache()
    en.enrich_cves(object(), ["CVE-1", "CVE-2"], live=live)
    en.enrich_cves(object(), ["CVE-1", "CVE-2", "CVE-3"], live=live)
    en.enrich_cves(object(), ["CVE-2"], live=live)

    assert calls == {"enrichment": 2, "epss": 2, "intel": 2}  # CVE-1/2 then CVE-3
    assert refresh_bulk_values == [True, False]  # bulk feeds refreshed once, then reused
