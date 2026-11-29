"""Analytics: new / remediated / open counted as host pairs, unique vulnerabilities and CVEs,
over a range, with filters and series."""

from datetime import date, datetime, timezone

from app.models.host_asset import HostAsset
from app.models.host_scan import VulnHostState
from app.models.vulnerability_group import VulnerabilityGroup


def _t(m, d):
    return datetime(2026, m, d, 12, tzinfo=timezone.utc)


def _setup(db):
    hosts = [HostAsset(host_key=f"h{i}") for i in range(3)]
    db.add_all(hosts)
    db.flush()

    def group(name, first, cves, prio, lob="Core", resolved=None, oem=None):
        g = VulnerabilityGroup(dedup_key=name, group_key=f"{name}::{lob}", node_type="STP", vulnerability_name=name,
                               lob=lob, max_severity="high", cve_list=cves, priority_bucket=prio, first_seen_at=first,
                               oem_vendor=oem, solution_status="resolved" if resolved else "no_remark", resolved_at=resolved)
        db.add(g)
        db.flush()
        return g

    a = group("A", _t(7, 5), ["CVE-1", "CVE-2"], "critical", oem="Cisco")
    b = group("B", _t(7, 20), ["CVE-2"], "high", lob="RAN", resolved=_t(8, 10))
    c = group("C", _t(8, 3), [], "medium")
    for g, hs, fixed in ((a, hosts, [None, _t(8, 15), None]), (b, hosts[:1], [_t(8, 10)]), (c, hosts[:2], [None, None])):
        for h, f in zip(hs, fixed):
            db.add(VulnHostState(lob=g.lob, group_key=g.group_key, host_asset_id=h.id, status="fixed" if f else "open",
                                 first_seen_at=g.first_seen_at, last_seen_at=g.first_seen_at, fixed_at=f))
    db.flush()


def _get(client, **params):
    params.setdefault("date_from", "2026-07-01")
    params.setdefault("date_to", "2026-08-31")
    return client.get("/api/analytics", params=params).json()


def test_new_counts_three_ways_and_by_month(client, db):
    _setup(db)
    body = _get(client, measure="new", interval="month")
    assert body["totals"] == {"vulnerabilities": 6, "unique": 3, "cves": 2}
    assert [p["total"] for p in body["points"]] == [4, 2]  # July: A x3 + B x1; August: C x2


def test_remediated_counts(client, db):
    _setup(db)
    body = _get(client, measure="remediated", unit="unique")
    # Pairs: A on h1 fixed 15 Aug, B fixed 10 Aug. Unique: B closed. CVEs: none fully closed (CVE-2 still on A).
    assert body["totals"] == {"vulnerabilities": 2, "unique": 1, "cves": 0}


def test_open_is_a_snapshot_at_the_end(client, db):
    _setup(db)
    july = _get(client, measure="open", date_to="2026-07-31")
    assert july["totals"] == {"vulnerabilities": 4, "unique": 2, "cves": 2}
    end = _get(client, measure="open")
    assert end["totals"] == {"vulnerabilities": 4, "unique": 2, "cves": 2}  # A x2 + C x2; A carries both CVEs


def test_filters_and_split(client, db):
    _setup(db)
    crit = _get(client, measure="new", priority=["critical"])
    assert crit["totals"]["unique"] == 1 and crit["totals"]["vulnerabilities"] == 3
    oem = _get(client, measure="new", oem_vendor=["Unknown OEM"])
    assert oem["totals"]["unique"] == 2
    split = _get(client, measure="new", unit="unique", split_by="lob")
    assert split["by_series"] == {"Core": 2, "RAN": 1} and split["series_keys"][0] == "Core"
    assert client.get("/api/analytics", params={"measure": "nope"}).status_code == 400
    assert client.get("/api/analytics", params={"date_from": "2026-09-01", "date_to": "2026-08-01"}).status_code == 400
    options = client.get("/api/analytics/options").json()
    assert options["lob"] == ["Core", "RAN"] and "Unknown OEM" in options["oem_vendor"]


def test_cve_total_does_not_change_with_split(client, db):
    _setup(db)
    plain = _get(client, measure="new")["totals"]["cves"]
    split = _get(client, measure="new", split_by="priority")["totals"]["cves"]
    assert plain == split == 2
