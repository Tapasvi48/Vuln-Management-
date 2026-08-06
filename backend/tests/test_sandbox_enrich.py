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
        def __init__(self, sources, links, vk, act):
            self.exploit_sources = sources
            self.exploit_links = links
            self.in_vulncheck_kev = vk
            self.active_exploitation = act
            self.exploit_available = bool(sources)

    monkeypatch.setattr(en, "get_cve_enrichment", lambda db, cves, **k: {
        "CVE-1": _Enr(7.5, ["CWE-79"]), "CVE-2": _Enr(9.8, ["CWE-89"])})
    monkeypatch.setattr(en, "get_epss_scores", lambda db, cves: {"CVE-1": (0.2, 0.8), "CVE-2": (0.9, 0.99)})
    monkeypatch.setattr(en, "get_exploit_intel", lambda db, cves: {
        "CVE-1": _Intel(["exploitdb"], {"exploitdb": ["u1"]}, False, False),
        "CVE-2": _Intel(["metasploit"], {"metasploit": ["u2"]}, True, True)})
    monkeypatch.setattr(en, "_is_kev", lambda db, cves: True)
    r = en.enrich_cves(object(), ["CVE-1", "CVE-2"])
    assert r.max_cvss_v3 == 9.8 and r.epss_score == 0.9 and r.is_kev is True
    assert set(r.exploit_sources) == {"exploitdb", "metasploit"} and r.active_exploitation is True
    assert set(r.cwe_ids) == {"CWE-79", "CWE-89"}
