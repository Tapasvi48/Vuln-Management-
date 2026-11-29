"""Rescans end to end: real .nessus files through run_ingestion, then asset identity,
host-scan records, per-host open/fixed, auto-close, reopen, credentialed comparability,
filtered CSVs, and regroup keeping a vulnerability's history."""

from datetime import datetime, timezone

import pytest
from sqlalchemy.orm import sessionmaker

import app.prioritization.pipeline as prio
from app.grouping.pipeline import regroup_lob
from app.ingestion.pipeline import run_ingestion
from app.models.host_asset import HostAsset
from app.models.host_scan import HostScan, VulnHostState
from app.models.line_of_business import LineOfBusiness
from app.models.scan_import import ScanImport
from app.models.vulnerability_group import VulnEvent, VulnerabilityGroup


def host(name=None, ip=None, items=(), mac=None, cred="true", start="Mon Nov 10 10:00:00 2026", uuid=None):
    tags = [f'<tag name="HOST_START">{start}</tag>', f'<tag name="HOST_END">{start}</tag>',
            f'<tag name="Credentialed_Scan">{cred}</tag>']
    if ip:
        tags.append(f'<tag name="host-ip">{ip}</tag>')
    if name:
        tags.append(f'<tag name="host-fqdn">{name}</tag>')
    if mac:
        tags.append(f'<tag name="mac-address">{mac}</tag>')
    if uuid:
        tags.append(f'<tag name="host-uuid">{uuid}</tag>')
    body = "".join(
        f'<ReportItem port="443" svc_name="www" protocol="tcp" severity="3" pluginID="{pid}" '
        f'pluginName="{pname}"><description>d</description><solution>s</solution>'
        f"<cvss3_base_score>7.5</cvss3_base_score></ReportItem>"
        for pid, pname in items
    )
    return f'<ReportHost name="{ip or name}"><HostProperties>{"".join(tags)}</HostProperties>{body}</ReportHost>'


def nessus(*hosts, policy="Full credentialed"):
    return ('<?xml version="1.0"?><NessusClientData_v2><Policy><policyName>' + policy
            + '</policyName></Policy><Report name="r">' + "".join(hosts) + "</Report></NessusClientData_v2>")


X = ("1001", "OpenSSL Vulnerability X")
INFO = ("19506", "Nessus Scan Information")


@pytest.fixture()
def ingest(db, tmp_path, monkeypatch):
    """Runs a file through the real ingestion against the test transaction."""
    monkeypatch.setattr(prio, "prioritize_dedup_keys", lambda *a, **k: True)
    # Hosts here have no inventory node type, which would otherwise give every host its own
    # group; identity by vulnerability name alone keeps one group across hosts.
    monkeypatch.setattr("app.grouping.pipeline.get_dedup_fields", lambda _db: [])
    factory = sessionmaker(bind=db.get_bind(), autoflush=False)
    lob = LineOfBusiness(name="Core")
    db.add(lob)
    db.flush()
    counter = {"n": 0}

    def run(content: str, *, fmt="nessus_xml", when=None, lob_obj=None):
        counter["n"] += 1
        suffix = ".nessus" if fmt == "nessus_xml" else ".csv"
        path = tmp_path / f"scan{counter['n']}{suffix}"
        path.write_text(content)
        scan = ScanImport(lob_id=(lob_obj or lob).id, filename=path.name, file_format=fmt,
                          storage_path=str(path), scan_timestamp=when or datetime(2026, 11, counter["n"], tzinfo=timezone.utc))
        db.add(scan)
        db.commit()
        run_ingestion(scan.id, str(path), lambda: factory())
        db.expire_all()
        assert db.get(ScanImport, scan.id).status == "complete", db.get(ScanImport, scan.id).error_message
        return scan

    run.lob = lob
    return run


def _group(db, name="OpenSSL Vulnerability X"):
    return db.query(VulnerabilityGroup).filter_by(vulnerability_name=name).one()


def _states(db, name="OpenSSL Vulnerability X"):
    key = _group(db, name).group_key
    return {(s.host_asset_id, s.status) for s in db.query(VulnHostState).filter_by(group_key=key).all()}


def test_fixed_per_host_then_closed_then_reopened(db, ingest):
    a = host("a.core", "10.0.0.1", [X, INFO], start="Mon Nov 10 10:00:00 2026")
    b = host("b.core", "10.0.0.2", [X, INFO], start="Mon Nov 10 10:00:00 2026")
    ingest(nessus(a, b))
    group = _group(db)
    assert group.host_count == 2 and group.solution_status != "resolved"
    assert group.first_seen_at == datetime(2026, 11, 10, 10, 0, tzinfo=timezone.utc)

    # Host A rescanned and clean; host B not scanned: fixed on A, still open on B.
    ingest(nessus(host("a.core", "10.0.0.1", [INFO], start="Tue Nov 11 10:00:00 2026")))
    group = _group(db)
    assert group.host_count == 1 and group.solution_status != "resolved"
    assert sorted(s for _h, s in _states(db)) == ["fixed", "open"]

    # Host B scanned and nothing at all found (no ReportItems): it was still scanned.
    ingest(nessus(host("b.core", "10.0.0.2", [], start="Wed Nov 12 10:00:00 2026")))
    group = _group(db)
    assert group.solution_status == "resolved" and group.closed_reason == "not_seen_in_scan"
    assert group.resolved_at == datetime(2026, 11, 12, 10, 0, tzinfo=timezone.utc)
    assert db.query(VulnEvent).filter_by(vulnerability_group_id=group.id, kind="auto_closed").count() == 1

    # It comes back on A.
    ingest(nessus(host("a.core", "10.0.0.1", [X, INFO], start="Thu Nov 13 10:00:00 2026")))
    group = _group(db)
    assert group.solution_status != "resolved" and group.host_count == 1
    assert db.query(VulnEvent).filter_by(vulnerability_group_id=group.id, kind="reopened").count() == 1
    # Its first-seen date did not restart.
    assert group.first_seen_at == datetime(2026, 11, 10, 10, 0, tzinfo=timezone.utc)


def test_uncredentialed_rescan_does_not_fix_a_credentialed_detection(db, ingest):
    ingest(nessus(host("a.core", "10.0.0.1", [X, INFO], cred="true", start="Mon Nov 10 10:00:00 2026")))
    ingest(nessus(host("a.core", "10.0.0.1", [INFO], cred="false", start="Tue Nov 11 10:00:00 2026")))
    assert _group(db).solution_status != "resolved"
    ingest(nessus(host("a.core", "10.0.0.1", [INFO], cred="true", start="Wed Nov 12 10:00:00 2026")))
    assert _group(db).solution_status == "resolved"


def test_filtered_csv_does_not_close_but_a_csv_with_scan_info_does(db, ingest):
    ingest(nessus(host("a.core", "10.0.0.1", [X, INFO], start="Mon Nov 10 10:00:00 2026")))
    header = "Plugin ID,Name,Host,DNS Name,Risk\n"
    ingest(header + "2002,Other finding,10.0.0.1,a.core,High\n", fmt="tenable_csv",
           when=datetime(2026, 11, 20, tzinfo=timezone.utc))
    assert _group(db).solution_status != "resolved"  # absence from a filtered export proves nothing
    ingest(header + "2002,Other finding,10.0.0.1,a.core,High\n19506,Nessus Scan Information,10.0.0.1,a.core,None\n",
           fmt="tenable_csv", when=datetime(2026, 11, 21, tzinfo=timezone.utc))
    assert _group(db).solution_status == "resolved"


def test_host_scan_records_and_last_scanned(db, ingest):
    ingest(nessus(host("a.core", "10.0.0.1", [X], uuid="AAAA-1", start="Mon Nov 10 10:00:00 2026")))
    ingest(nessus(host(None, "10.0.0.1", [X], uuid="AAAA-1", cred="false", start="Tue Nov 11 09:00:00 2026")))
    assets = db.query(HostAsset).all()
    assert len(assets) == 1  # same scanner UUID: one asset though the FQDN went missing
    asset = assets[0]
    assert asset.scanner_uuid == "aaaa-1" and asset.lob == "Core"
    assert asset.last_scanned_at == datetime(2026, 11, 11, 9, 0, tzinfo=timezone.utc)
    assert asset.last_credentialed is False and asset.scan_count == 2
    scans = db.query(HostScan).order_by(HostScan.scan_ended_at).all()
    assert [s.credentialed for s in scans] == [True, False]
    assert scans[0].properties["host-fqdn"] == "a.core"


def test_identity_keeps_shared_ips_apart_and_merges_name_then_ip(db, ingest):
    # OS and its iLO share an IP but have different MACs: two assets.
    ingest(nessus(host("srv1.core", "10.0.0.9", [X], mac="00:11:22:33:44:55"),
                  host("ilo-srv1.core", "10.0.0.9", [X], mac="AA:BB:CC:DD:EE:FF")))
    assert db.query(HostAsset).filter(HostAsset.host_ip == "10.0.0.9").count() == 2
    # A host seen by name first and IP-only later is the same asset.
    ingest(nessus(host("c.core", "10.0.0.3", [X])))
    ingest(nessus(host(None, "10.0.0.3", [X])))
    assert db.query(HostAsset).filter(HostAsset.host_ip == "10.0.0.3").count() == 1


def test_same_ip_in_another_lob_is_another_asset(db, ingest):
    other = LineOfBusiness(name="Enterprise")
    db.add(other)
    db.flush()
    ingest(nessus(host(None, "10.0.0.5", [X])))
    ingest(nessus(host(None, "10.0.0.5", [X])), lob_obj=other)
    assert {h.lob for h in db.query(HostAsset).filter(HostAsset.host_ip == "10.0.0.5").all()} == {"Core", "Enterprise"}


def test_regroup_keeps_status_follow_up_and_history(db, ingest):
    ingest(nessus(host("a.core", "10.0.0.1", [X, INFO])))
    group = _group(db)
    group.solution_status = "solution_not_available"
    group.vendor_name = "Nokia"
    db.add(VulnEvent(vulnerability_group_id=group.id, kind="note", detail="raised TAC", actor="user"))
    db.commit()
    group_id = group.id

    regroup_lob(db, ingest.lob.id)
    db.expire_all()
    group = _group(db)
    assert group.id == group_id  # same row: nothing deleted
    assert (group.solution_status, group.vendor_name) == ("solution_not_available", "Nokia")
    assert db.query(VulnEvent).filter_by(vulnerability_group_id=group.id, kind="note").count() == 1


def test_a_scan_with_another_policy_does_not_close(db, ingest):
    ingest(nessus(host("a.core", "10.0.0.1", [X, INFO], start="Mon Nov 10 10:00:00 2026")))
    # A discovery scan of the same host is a complete result, but never ran the check.
    ingest(nessus(host("a.core", "10.0.0.1", [INFO], start="Tue Nov 11 10:00:00 2026"), policy="Host discovery"))
    assert _group(db).solution_status != "resolved"
    assert db.query(ScanImport).filter_by(policy_name="Host discovery").count() == 1
    ingest(nessus(host("a.core", "10.0.0.1", [INFO], start="Wed Nov 12 10:00:00 2026")))
    assert _group(db).solution_status == "resolved"


# --- deduplication and inventory-first ------------------------------------------------------

def _inventory(db, tmp_path, lob, rows: str):
    from app.ingestion.inventory_matcher import run_inventory_match
    from app.models.inventory_import import InventoryImport

    path = tmp_path / f"inv{abs(hash(rows))}.csv"
    path.write_text("IP,Node Type,Owner\n" + rows)
    inv = InventoryImport(lob_id=lob.id, filename=path.name, file_format="csv", storage_path=str(path),
                          detected_columns=["IP", "Node Type", "Owner"],
                          column_mapping={"host_id_column": "IP", "host_id_field": "ip",
                                          "field_map": {"node_type": "Node Type", "owner": "Owner"}})
    db.add(inv)
    db.commit()
    factory = sessionmaker(bind=db.get_bind(), autoflush=False)
    run_inventory_match(inv.id, lambda: factory())
    db.expire_all()
    return db.get(InventoryImport, inv.id)


def test_same_plugin_on_unclassified_hosts_is_one_vulnerability(db, ingest, monkeypatch):
    """Default dedup fields (node type + OEM), neither known for these hosts: still one row.
    A blank field used to fold in the host id, so nothing without an OEM was deduplicated."""
    monkeypatch.setattr("app.grouping.pipeline.get_dedup_fields", lambda _db: ["node_type", "oem_vendor"])
    ingest(nessus(host(ip="10.0.0.1", items=[X]), host(ip="10.0.0.2", items=[X]), host(ip="10.0.0.3", items=[X])))
    groups = db.query(VulnerabilityGroup).filter(VulnerabilityGroup.vulnerability_name == X[1]).all()
    assert len(groups) == 1


def test_inventory_before_scan_creates_assets_and_the_scan_attaches(db, ingest, tmp_path, monkeypatch):
    monkeypatch.setattr("app.grouping.pipeline.get_dedup_fields", lambda _db: ["node_type", "oem_vendor"])
    inv = _inventory(db, tmp_path, ingest.lob, "10.0.0.1,MME,Core Ops\n10.0.0.2,MME,Core Ops\n10.0.0.9,HLR,Core Ops\n")
    assert (inv.status, inv.row_count, inv.matched_count, inv.unmatched_count) == ("complete", 3, 0, 3)
    never = db.query(HostAsset).filter(HostAsset.lob == "Core").all()
    assert {h.host_ip for h in never} == {"10.0.0.1", "10.0.0.2", "10.0.0.9"}
    assert all(h.node_type and (h.scan_count or 0) == 0 for h in never)

    ingest(nessus(host(ip="10.0.0.1", items=[X]), host(ip="10.0.0.2", items=[X])))
    hosts = db.query(HostAsset).filter(HostAsset.lob == "Core").all()
    assert len(hosts) == 3  # the scan attached to the inventory assets, no duplicates
    by_ip = {h.host_ip: h for h in hosts}
    assert by_ip["10.0.0.1"].scan_count == 1 and by_ip["10.0.0.9"].scan_count == 0
    (group,) = db.query(VulnerabilityGroup).filter(VulnerabilityGroup.vulnerability_name == X[1]).all()
    assert group.node_type == "MME"  # classified already, and the two hosts deduplicated


def test_hosts_api_lists_never_scanned_inventory_assets(db, client, ingest, tmp_path):
    _inventory(db, tmp_path, ingest.lob, "10.0.0.5,eNodeB,RAN\n")
    ingest(nessus(host(ip="10.0.0.6", items=[X])))
    never = client.get("/api/hosts", params={"scanned": "no", "lob": "Core"}).json()
    assert [h["host_ip"] for h in never["items"]] == ["10.0.0.5"]
    scanned = client.get("/api/hosts", params={"scanned": "yes", "lob": "Core"}).json()
    assert [h["host_ip"] for h in scanned["items"]] == ["10.0.0.6"]
    page = client.get("/api/hosts", params={"lob": "Core", "limit": 1, "offset": 1}).json()
    assert page["total"] == 2 and len(page["items"]) == 1


def test_deleting_scan_and_inventory_in_either_order_leaves_no_assets(db, client, ingest, tmp_path):
    from app.models.inventory_import import InventoryImport

    def core_hosts():
        db.expire_all()
        return {h.host_ip: h for h in db.query(HostAsset).filter(HostAsset.lob == "Core").all()}

    # inventory, then scan; delete scan first, then inventory
    inv = _inventory(db, tmp_path, ingest.lob, "10.0.0.1,MME,Core Ops\n10.0.0.9,HLR,Core Ops\n")
    scan = ingest(nessus(host(ip="10.0.0.1", items=[X]), host(ip="10.0.0.2", items=[X])))
    assert set(core_hosts()) == {"10.0.0.1", "10.0.0.2", "10.0.0.9"}
    assert client.delete(f"/api/scans/{scan.id}").status_code == 204
    hosts = core_hosts()
    assert set(hosts) == {"10.0.0.1", "10.0.0.9"}  # .2 was only in the scan
    assert hosts["10.0.0.1"].scan_count == 0 and hosts["10.0.0.1"].last_scanned_at is None
    assert db.query(VulnerabilityGroup).filter(VulnerabilityGroup.lob == "Core").count() == 0
    assert client.delete(f"/api/inventory/{inv.id}").status_code == 204
    assert core_hosts() == {}

    # scan, then inventory; delete inventory first, then scan
    scan = ingest(nessus(host(ip="10.0.0.1", items=[X])))
    inv = _inventory(db, tmp_path, ingest.lob, "10.0.0.1,MME,Core Ops\n10.0.0.9,HLR,Core Ops\n")
    assert core_hosts()["10.0.0.1"].node_type == "MME"
    assert client.delete(f"/api/inventory/{inv.id}").status_code == 204
    hosts = core_hosts()
    assert set(hosts) == {"10.0.0.1"}  # the inventory-only asset is gone
    assert hosts["10.0.0.1"].node_type is None  # its classification was undone
    assert db.query(InventoryImport).count() == 0
    assert client.delete(f"/api/scans/{scan.id}").status_code == 204
    assert core_hosts() == {}
