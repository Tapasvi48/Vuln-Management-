"""Two-signal scoring: CrowdStrike risk (ExPRT or exploit status, public fallback when
CrowdStrike has no data) and node criticality; floors; compensating controls."""

import pytest

from app.prioritization import scoring
from app.prioritization.pipeline import Signals, _bucket_floor, _evidence_set, _floor_for_node, _tags_for


def _score(node=5, **kw):
    return scoring.compute_score(scoring.ScoreInput(node_criticality=node, **kw))


def _part(result, key):
    return next(c for c in result.contributions if c.key == key)


def test_two_signals_only():
    assert scoring.SIGNAL_KEYS == ("threat", "node_criticality")
    r = _score(exprt_rating="CRITICAL", cs_has_data=True)
    assert sum(r.weights_used.values()) == pytest.approx(100)
    assert [c.key for c in r.contributions] == ["threat", "node_criticality"]


def test_exprt_alone_rates_the_cve():
    r = _score(exprt_rating="MEDIUM", cs_exploit_status=90, cs_has_data=True)
    assert _part(r, "threat").normalized == 0.4 and r.cve_risk_source == "crowdstrike"
    # Public facts are ignored while CrowdStrike rates the CVE.
    a = _score(exprt_rating="LOW", cs_has_data=True, cvss_v3=10.0, epss_score=0.9, evidence={"cisa_kev"})
    assert _part(a, "threat").normalized == scoring.EXPRT_NORMALIZED["LOW"]


@pytest.mark.parametrize(
    "kw, rating",
    [
        ({"evidence": {"cisa_kev"}, "cvss_v3": 5.0}, "CRITICAL"),
        ({"evidence": {"telecom_campaign"}}, "CRITICAL"),
        ({"evidence": {"weaponized_exploit"}, "cvss_v3": 9.8}, "CRITICAL"),
        ({"evidence": {"weaponized_exploit"}, "cvss_v3": 5.3}, "HIGH"),
        ({"evidence": {"public_poc"}, "cvss_v3": 7.5}, "HIGH"),
        ({"epss_score": 0.2, "cvss_v3": 5.0}, "HIGH"),
        ({"cvss_v3": 9.1}, "HIGH"),
        ({"evidence": {"public_poc"}, "cvss_v3": 5.0}, "MEDIUM"),
        ({"epss_score": 0.02}, "MEDIUM"),
        ({"cvss_v3": 7.5, "epss_score": 0.001}, "MEDIUM"),
        ({"evidence": {"telecom_weakness"}}, "MEDIUM"),
        ({"cvss_v3": 5.0, "epss_score": 0.001}, "LOW"),
        ({}, "LOW"),
    ],
)
def test_public_rating_rules(kw, rating):
    assert scoring.public_rating(scoring.ScoreInput(**kw))[0] == rating
    r = _score(**kw)
    assert r.cve_risk_source == "public" and _part(r, "threat").normalized == scoring.EXPRT_NORMALIZED[rating]
    assert _part(r, "threat").detail.startswith(f"Public rating {rating.capitalize()}")


def test_crowdstrike_record_without_exprt_uses_the_public_rating():
    r = _score(cs_has_data=True, cs_exploit_status=30, cvss_v3=9.5)
    assert r.cve_risk_source == "public" and _part(r, "threat").normalized == 0.75


def test_unknown_to_crowdstrike_is_not_scored_as_low():
    assert _score(cvss_v3=9.8).score > _score(exprt_rating="LOW", cs_has_data=True).score


def test_node_criticality_drives_the_ranking():
    hss = _score(node=9, exprt_rating="HIGH", cs_has_data=True)
    printer = _score(node=2, exprt_rating="HIGH", cs_has_data=True)
    assert hss.score > printer.score
    assert _part(hss, "node_criticality").detail.startswith("9/10")


def test_retired_weight_keys_are_dropped():
    weights = scoring.normalize_weights({"cve_risk": 40, "exploit_evidence": 30, "node_criticality": 70})
    assert set(weights) == {"threat", "node_criticality"} and weights["node_criticality"] == 70


def test_compensating_control_scales_the_score_and_is_capped():
    base = _score(exprt_rating="CRITICAL", cs_has_data=True)
    reduced = _score(exprt_rating="CRITICAL", cs_has_data=True, control_reduction=0.3)
    assert reduced.score == pytest.approx(base.score * 0.7, abs=0.01)
    capped = _score(exprt_rating="CRITICAL", cs_has_data=True, control_reduction=0.95)
    assert capped.control_reduction == scoring.DEFAULT_OPTIONS["max_control_reduction"]


@pytest.mark.parametrize("status, tier", [(90, "cs_actively_used"), (60, "cs_easily_accessible"), (30, "cs_exploit_available")])
def test_exploit_status_maps_to_one_evidence_tier(status, tier):
    assert _evidence_set(Signals(cs_exploit_status=status), None, True) == {tier}


def test_telecom_intel_is_evidence():
    signals = Signals(telecom_campaign=True, telecom_weakness=True)
    assert _evidence_set(signals, None, False) == {"telecom_campaign", "telecom_weakness"}
    assert {"telecom_campaign", "telecom_weakness"} <= set(_tags_for(signals))


def test_floors():
    assert _bucket_floor(Signals(cs_exploit_status=90)) == "high"
    assert _bucket_floor(Signals(cs_telecom_actors=["X"])) == "high"
    assert _bucket_floor(Signals(telecom_campaign=True)) == "high"
    assert _bucket_floor(Signals(telecom_weakness=True)) == "medium"
    assert _bucket_floor(Signals(cs_exploit_status=60)) is None
    used = Signals(cs_exploit_status=90)
    assert _floor_for_node(_bucket_floor(used), used, 9, 8) == "critical"
    assert _floor_for_node(_bucket_floor(used), used, 2, 8) == "high"
    assert _floor_for_node("high", used, 10, 0) == "high"
