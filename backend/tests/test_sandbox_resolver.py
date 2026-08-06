from app.sandbox import rocky_resolver as rr
from app.models.sandbox import RlsaCveCache


def test_extract_from_name():
    assert rr.extract_cves_from_name("foo CVE-2024-1234 bar cve-2023-9") == ["CVE-2024-1234", "CVE-2023-9"]
    assert rr.extract_cves_from_name("RLSA-2024:1") == []


def test_cve_in_name_wins(db):
    cves, src = rr.resolve_cves(db, "Something CVE-2024-5555")
    assert cves == ["CVE-2024-5555"] and src == "cve_in_name"


def test_rlsa_via_osv(db, monkeypatch):
    monkeypatch.setattr(rr, "_osv_lookup", lambda advisory: ["CVE-2024-1111", "CVE-2024-2222"])
    cves, src = rr.resolve_cves(db, "RLSA-2024:1234")
    assert set(cves) == {"CVE-2024-1111", "CVE-2024-2222"} and src == "osv"
    monkeypatch.setattr(rr, "_osv_lookup", lambda advisory: (_ for _ in ()).throw(AssertionError("should be cached")))
    cves2, _ = rr.resolve_cves(db, "RLSA-2024:1234")
    assert set(cves2) == {"CVE-2024-1111", "CVE-2024-2222"}


def test_unresolved(db, monkeypatch):
    monkeypatch.setattr(rr, "_osv_lookup", lambda advisory: [])
    cves, src = rr.resolve_cves(db, "RLSA-2099:9")
    assert cves == [] and src == "unresolved"


def test_osv_error_is_miss(db, monkeypatch):
    def boom(advisory):
        raise RuntimeError("network")
    monkeypatch.setattr(rr, "_osv_lookup", boom)
    cves, src = rr.resolve_cves(db, "RLSA-2099:8")
    assert cves == [] and src == "unresolved"
