"""Telecom intel (campaign watchlist, weak-configuration patterns), compensating-control
matching, and CVSS vector decoding."""

from datetime import date, timedelta

import pytest

from app.models.risk_context import CompensatingControl, TelecomIntelEntry
from app.prioritization import controls, telecom_intel
from app.prioritization.cvss_vector import decode_cvss_vector, summarize
from app.prioritization.telecom_catalog import TelecomCatalog


def test_seed_is_idempotent_and_respects_a_switched_off_entry(db):
    assert telecom_intel.ensure_seeded(db) == len(telecom_intel.SEED)
    db.get(TelecomIntelEntry, "CVE-2023-20198").is_active = False
    db.commit()
    assert telecom_intel.ensure_seeded(db) == 0
    hits = telecom_intel.campaign_hits(db, ["cve-2023-20198", "CVE-2018-0171", "CVE-1999-1"])
    assert [h.cve_id for h in hits] == ["CVE-2018-0171"]


def test_import_csv_adds_and_updates(db):
    n = telecom_intel.import_csv(
        db, "CVE,Actor,Reference\nCVE-2025-0001,Some Group,GSMA bulletin 12\nnot-a-cve,x,y\n"
    )
    assert n == 1
    entry = db.get(TelecomIntelEntry, "CVE-2025-0001")
    assert (entry.campaign, entry.source, entry.origin) == ("Some Group", "GSMA bulletin 12", "import")
    with pytest.raises(ValueError):
        telecom_intel.import_csv(db, "a,b\n1,2\n")


@pytest.mark.parametrize(
    "name, pattern",
    [
        ("SNMP Agent Default Community Name (public)", "snmp_default"),
        ("Unencrypted Telnet Server", "cleartext_admin"),
        ("Default Password (admin) for 'admin' Account", "default_credentials"),
        ("Cisco Smart Install Protocol Misuse", "smart_install"),
        ("Unsupported Version of Cisco IOS XE", "unsupported"),
        ("IPMI v2.0 Password Hash Disclosure / Cipher Suite Zero Authentication Bypass", "mgmt_exposed"),
    ],
)
def test_weakness_patterns(name, pattern):
    assert pattern in [p.id for p in telecom_intel.weakness_hits(name)]


@pytest.mark.parametrize("name", ["Apache Log4j RCE (Log4Shell)", "SSL Certificate Expiry", "", None])
def test_ordinary_findings_match_no_weakness_pattern(name):
    assert telecom_intel.weakness_hits(name) == []


def _facts(**kw):
    base = dict(node_types={"vHSS-FE"}, lobs={"Core"}, cves={"CVE-2021-44228"},
                plugin_ids={"156327"}, vulnerability_name="Apache Log4j RCE")
    return controls.FindingFacts(**{**base, **kw})


def test_control_scope_matching():
    catalog = TelecomCatalog()
    # "HSS" covers the inventory spelling "vHSS-FE" through the catalog.
    assert controls.control_matches({"node_types": ["HSS"]}, _facts(), catalog)
    assert not controls.control_matches({"node_types": ["STP"]}, _facts(), catalog)
    # Fields AND together; values within a field OR.
    assert controls.control_matches({"node_types": ["HSS"], "cves": ["cve-2021-44228", "CVE-1"]},
                                    _facts(), catalog)
    assert not controls.control_matches({"node_types": ["HSS"], "lobs": ["Enterprise"]},
                                        _facts(), catalog)
    assert controls.control_matches({"name_contains": "log4j"}, _facts(), catalog)
    assert controls.control_matches({"plugin_ids": "156327, 1"}, _facts(), catalog)
    # A control that names nothing covers nothing.
    assert not controls.control_matches({}, _facts(), catalog)


def test_largest_reduction_applies_and_expired_controls_do_not(db):
    yesterday = date.today() - timedelta(days=1)
    db.add_all([
        CompensatingControl(name="Signalling firewall", reduction_pct=30, scope={"node_types": ["HSS"]}),
        CompensatingControl(name="ACL", reduction_pct=10, scope={"node_types": ["HSS"]}),
        CompensatingControl(name="Stale", reduction_pct=80, scope={"node_types": ["HSS"]},
                            review_by=yesterday),
        CompensatingControl(name="Off", reduction_pct=80, scope={"node_types": ["HSS"]},
                            is_active=False),
    ])
    db.flush()
    applied = controls.applicable_controls(controls.active_controls(db), _facts(), TelecomCatalog())
    assert sorted(c.name for c in applied) == ["ACL", "Signalling firewall"]
    assert controls.reduction_for(applied) == 0.30
    assert controls.reduction_for([]) == 0.0


def test_decode_cvss_vector():
    decoded = decode_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
    assert [d["key"] for d in decoded] == ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
    assert decoded[0] == {"key": "AV", "label": "Attack vector", "value": "Network", "code": "N"}
    assert summarize(decoded) == "Remote, no login needed, no user action"
    local = decode_cvss_vector("CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
    assert summarize(local) == "Local access, needs admin rights, needs a user to act, hard to pull off"
    assert decode_cvss_vector(None) == [] and decode_cvss_vector("AV:N/AC:L/Au:N/C:P/I:P/A:P") == []


def test_telecom_intel_and_controls_api(client):
    listing = client.get("/api/telecom-intel").json()
    assert len(listing["entries"]) == len(telecom_intel.SEED)
    assert {p["id"] for p in listing["patterns"]} >= {"snmp_default", "default_credentials"}

    assert client.put("/api/telecom-intel", json={"cve_id": "nope"}).status_code == 400
    added = client.put("/api/telecom-intel",
                       json={"cve_id": "cve-2025-1234", "campaign": "X", "source": "PSIRT"}).json()
    assert added["cve_id"] == "CVE-2025-1234" and added["origin"] == "manual"
    assert client.delete("/api/telecom-intel/CVE-2025-1234").status_code == 204
    # Removing a seed entry switches it off rather than deleting it.
    assert client.delete("/api/telecom-intel/CVE-2018-0171").status_code == 204
    seed = next(e for e in client.get("/api/telecom-intel").json()["entries"]
                if e["cve_id"] == "CVE-2018-0171")
    assert seed["is_active"] is False

    assert client.post("/api/compensating-controls", json={"name": "Empty"}).status_code == 400
    created = client.post(
        "/api/compensating-controls",
        json={"name": "Signalling firewall", "reduction_pct": 30,
              "scope": {"node_types": ["STP", "DRA"]}},
    )
    assert created.status_code == 201
    control = created.json()
    assert control["scope"]["node_types"] == ["DRA", "STP"] and control["expired"] is False
    updated = client.put(f"/api/compensating-controls/{control['id']}",
                         json={"name": "Signalling FW", "reduction_pct": 40,
                               "scope": {"cves": ["cve-2021-1"]}}).json()
    assert updated["reduction_pct"] == 40 and updated["scope"]["cves"] == ["CVE-2021-1"]
    assert client.delete(f"/api/compensating-controls/{control['id']}").status_code == 204
    assert client.get("/api/compensating-controls").json() == []


def test_controls_template_and_import(client):
    template = client.get("/api/compensating-controls/template")
    assert template.status_code == 200
    first = client.post("/api/compensating-controls/import",
                        files={"file": ("c.xlsx", template.content,
                                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")}).json()
    assert first == {"created": 2, "updated": 0, "skipped": 0, "errors": []}
    again = client.post("/api/compensating-controls/import",
                        files={"file": ("c.xlsx", template.content, "application/octet-stream")}).json()
    assert again["updated"] == 2
    names = {c["name"]: c for c in client.get("/api/compensating-controls").json()}
    assert names["Signalling firewall in front of STP/DRA"]["scope"]["node_types"] == ["DRA", "STP"]
    assert names["Telnet restricted to jump hosts"]["reduction_pct"] == 40
    bad = client.post("/api/compensating-controls/import",
                      files={"file": ("c.csv", "Control Name,Lowers Score By (%)\nX,95\nY,20\n", "text/csv")}).json()
    assert bad["skipped"] == 2 and "5-90" in bad["errors"][0]
