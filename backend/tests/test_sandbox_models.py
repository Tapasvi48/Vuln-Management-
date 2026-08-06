import uuid

from app.models.sandbox import RlsaCveCache, SandboxBatch, SandboxVuln


def test_batch_defaults(db):
    b = SandboxBatch(name="test.csv")
    db.add(b)
    db.flush()
    db.refresh(b)
    assert b.status == "uploaded" and b.total == 0 and b.done_count == 0


def test_vuln_and_cache(db):
    b = SandboxBatch(name="t")
    db.add(b)
    db.flush()
    v = SandboxVuln(batch_id=b.id, node_type="db", vulnerability_name="RLSA-2024:1")
    db.add(v)
    db.flush()
    db.refresh(v)
    assert v.cve_list == [] and v.is_kev is False and v.exploit_links == {}
    c = RlsaCveCache(advisory_id="RLSA-2024:1", cve_ids=["CVE-2024-1"])
    db.add(c)
    db.flush()
    assert db.get(RlsaCveCache, "RLSA-2024:1").cve_ids == ["CVE-2024-1"]
