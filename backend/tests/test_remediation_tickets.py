import uuid

from app.models.contact import Contact
from app.models.line_of_business import LineOfBusiness
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation.tickets import scoped_ranked_vulns, sync_tickets


def _v(lob, node, oem, bucket, risk, name):
    return VulnerabilityGroup(
        dedup_key=f"{node}:{name}:{oem}", group_key=f"{node}:{name}:{oem}::{lob}:{uuid.uuid4()}",
        node_type=node, vulnerability_name=name, oem_vendor=oem, lob=lob,
        max_severity="high", priority_bucket=bucket, risk_score=risk)


def _setup(db, scope_mode="lob", scope_filters=None):
    lob = LineOfBusiness(name="Payments")
    db.add(lob)
    db.flush()
    db.add_all([
        _v("Payments", "perimeter", "Ivanti", "critical", 90, "CVE-A"),
        _v("Payments", "perimeter", "PaloAlto", "high", 70, "CVE-B"),
        _v("Payments", "endpoint", "Ivanti", "medium", 40, "CVE-C"),
        _v("OtherLob", "perimeter", "Ivanti", "critical", 99, "CVE-D")])
    c = Contact(name="Al", email="al@vendor.com", lob_id=lob.id,
                scope_mode=scope_mode, scope_lob_id=lob.id, scope_filters=scope_filters or {})
    db.add(c)
    db.flush()
    return c


def test_lob_scope_ranked(db):
    c = _setup(db)
    assert [v.vulnerability_name for v in scoped_ranked_vulns(db, c)] == ["CVE-A", "CVE-B", "CVE-C"]


def test_filter_scope(db):
    c = _setup(db, scope_mode="filter", scope_filters={"node_type": ["perimeter"], "oem_vendor": ["Ivanti"]})
    assert [v.vulnerability_name for v in scoped_ranked_vulns(db, c)] == ["CVE-A"]


def test_sync_idempotent(db):
    c = _setup(db)
    assert len(sync_tickets(db, c)) == 3
    assert len(sync_tickets(db, c)) == 3
