"""Criticality rules: the field-scoped {field_key: {value: weight}} store, and the
resolve_node_criticality precedence that drives the node_criticality signal (best field-rule
match, per-asset label override, else the 5/10 default)."""

import pytest

from app.models.finding import NormalizedFinding, RawFinding
from app.models.host_asset import HostAsset
from app.models.scan_import import ScanImport
from app.models.template import VulnFieldDefinition
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance
from app.prioritization.pipeline import resolve_node_criticality
from app.settings_store import (
    NODE_TYPE_CRITICALITY_KEY,
    get_criticality_rules,
    set_criticality_rules,
    set_setting,
)


@pytest.fixture()
def group_with_host(db):
    """A group carrying one host, so resolve_node_criticality has something to match on."""
    host = HostAsset(host_key="host-1", node_type="router", custom_fields={"hardware_make_oem": "Cisco"})
    db.add(host)
    db.flush()

    scan = ScanImport(filename="t.nessus", file_format="nessus_xml", storage_path="/tmp/t")
    db.add(scan)
    db.flush()

    raw = RawFinding(
        scan_import_id=scan.id, plugin_id="1", plugin_name="p", severity=3
    )
    db.add(raw)
    db.flush()

    normalized = NormalizedFinding(
        raw_finding_id=raw.id, vulnerability_name="v", normalized_severity="high"
    )
    db.add(normalized)
    db.flush()

    group = VulnerabilityGroup(
        dedup_key="dk", group_key="dk::Banking", node_type="router",
        vulnerability_name="v", lob="Banking", max_severity="high",
    )
    db.add(group)
    db.flush()

    db.add(VulnerabilityGroupInstance(
        vulnerability_group_id=group.id,
        normalized_finding_id=normalized.id,
        host_asset_id=host.id,
    ))
    db.flush()
    return group, host


def test_rules_round_trip(db):
    rules = {"node_type": {"router": 9}, "hardware_make_oem": {"Cisco": 8}}
    set_criticality_rules(db, rules)
    assert get_criticality_rules(db) == rules


def test_legacy_flat_map_is_treated_as_node_type(db):
    set_setting(db, NODE_TYPE_CRITICALITY_KEY, {"router": 9, "domain controller": 7})
    assert get_criticality_rules(db) == {
        "node_type": {"router": 9, "domain controller": 7}
    }


def test_empty_rules(db):
    assert get_criticality_rules(db) == {}


def test_resolve_matches_node_type_rule(db, group_with_host):
    group, _host = group_with_host
    rules = {"node_type": {"router": 9}}
    assert resolve_node_criticality(db, [group.id], rules) == 9


def test_resolve_matches_custom_field_rule(db, group_with_host):
    group, _host = group_with_host
    rules = {"hardware_make_oem": {"Cisco": 8}}
    assert resolve_node_criticality(db, [group.id], rules) == 8


def test_resolve_takes_highest_match_across_fields(db, group_with_host):
    group, _host = group_with_host
    rules = {"node_type": {"router": 4}, "hardware_make_oem": {"Cisco": 8}}
    assert resolve_node_criticality(db, [group.id], rules) == 8


def test_resolve_default_is_five(db, group_with_host):
    group, _host = group_with_host
    assert resolve_node_criticality(db, [group.id], {}) == 5


def test_per_asset_label_overrides_rules(db, group_with_host):
    group, host = group_with_host
    host.criticality = "low"  # rank 4, below the rule's 9
    db.flush()
    rules = {"node_type": {"router": 9}}
    assert resolve_node_criticality(db, [group.id], rules) == 4


def test_rule_weights_must_be_1_to_10(client):
    bad = client.put(
        "/api/settings/node-criticality", json={"rules": {"node_type": {"router": 11}}}
    )
    assert bad.status_code == 400
    ok = client.put(
        "/api/settings/node-criticality", json={"rules": {"node_type": {"router": 9}}}
    )
    assert ok.status_code == 200
    assert ok.json()["rules"] == {"node_type": {"router": 9}}
    assert ok.json()["default_weight"] == 5


def test_values_endpoint_lists_estate_values(db, client):
    db.add(HostAsset(
        host_key="a", node_type="router", custom_fields={"hardware_make_oem": "Cisco"}
    ))
    db.add(HostAsset(
        host_key="b", node_type="router", custom_fields={"hardware_make_oem": "Cisco"}
    ))
    db.add(HostAsset(
        host_key="c", node_type="firewall", custom_fields={"hardware_make_oem": "Palo Alto"}
    ))
    db.add(VulnFieldDefinition(
        field_key="hardware_make_oem", label="Hardware Make/OEM",
        field_type="text", source="inventory",
    ))
    db.flush()

    body = client.get("/api/settings/node-criticality/values").json()
    fields = {f["field_key"]: f for f in body["fields"]}
    assert set(fields) == {"node_type", "hardware_make_oem"}
    assert fields["hardware_make_oem"]["label"] == "Hardware Make/OEM"
    cisco = next(v for v in fields["hardware_make_oem"]["values"] if v["value"] == "Cisco")
    assert cisco["host_count"] == 2
    assert cisco["weight"] is None
    router = next(v for v in fields["node_type"]["values"] if v["value"] == "router")
    assert router["host_count"] == 2
    # node_type sorts first.
    assert body["fields"][0]["field_key"] == "node_type"
