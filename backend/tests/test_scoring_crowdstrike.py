"""The four-signal scorer: cve_risk takes ExPRT or falls back to EPSS+CVSS (never both),
CrowdStrike / telecom evidence tiers, the bucket floors, and compensating controls."""

import pytest

from app.prioritization import scoring
from app.prioritization.pipeline import (
    Signals,
    _bucket_floor,
    _evidence_set,
    _floor_for_node,
    _tags_for,
)


def _score(**kwargs):
    return scoring.compute_score(scoring.ScoreInput(cvss_v3=8.0, epss_percentile=0.5,
                                                    node_criticality=5, host_count=1, **kwargs))


def _points(result, key):
    return next(c for c in result.contributions if c.key == key)


def test_there_are_four_signals_and_no_ai_signal():
    assert scoring.SIGNAL_KEYS == ("exploit_evidence", "cve_risk", "node_criticality", "host_count")
    assert sum(_score().weights_used.values()) == pytest.approx(100)
    # The model's opinion is accepted for compatibility and changes nothing.
    assert _score(ai_risk_score=100, ai_exploitability_score=100).score == _score().score


def test_exprt_replaces_epss_and_cvss_rather_than_adding_to_them():
    rated = _score(exprt_rating="LOW")
    assert rated.cve_risk_source == "exprt"
    assert _points(rated, "cve_risk").normalized == scoring.EXPRT_NORMALIZED["LOW"]
    # CVSS 8.0 / EPSS 0.5 are ignored once CrowdStrike has rated it: raising them changes nothing.
    louder = scoring.compute_score(scoring.ScoreInput(
        cvss_v3=10.0, epss_percentile=1.0, node_criticality=5, host_count=1, exprt_rating="LOW"))
    assert louder.score == rated.score


def test_rating_orders_the_score():
    scores = [_score(exprt_rating=r).score for r in ("LOW", "MEDIUM", "HIGH", "CRITICAL")]
    assert scores == sorted(scores) and len(set(scores)) == 4


def test_without_exprt_cve_risk_is_the_epss_cvss_blend():
    result = _score()
    assert result.cve_risk_source == "epss_cvss"
    assert _points(result, "cve_risk").normalized == pytest.approx(0.5 * 0.5 + 0.5 * 0.8)
    assert "no ExPRT" in _points(result, "cve_risk").detail


def test_unknown_to_crowdstrike_is_not_scored_as_low():
    assert _score(exprt_rating=None).score > _score(exprt_rating="LOW").score


def test_one_missing_public_score_does_not_halve_the_signal():
    only_cvss = scoring.compute_score(scoring.ScoreInput(cvss_v3=8.0))
    assert _points(only_cvss, "cve_risk").normalized == pytest.approx(0.8)
    nothing = scoring.compute_score(scoring.ScoreInput())
    assert _points(nothing, "cve_risk").normalized == 0
    assert _points(nothing, "cve_risk").detail == "no CVE data"


def test_retired_weight_keys_in_a_stored_config_are_dropped():
    weights = scoring.normalize_weights({"epss": 15, "cvss": 15, "ai_judgment": 10,
                                         "crowdstrike_exprt": 20, "node_criticality": 40})
    assert set(weights) == set(scoring.SIGNAL_KEYS)
    assert weights["node_criticality"] == 40
    assert weights["cve_risk"] == scoring.DEFAULT_WEIGHTS["cve_risk"]


def test_config_saved_before_a_signal_existed_keeps_it_enabled():
    legacy = ["exploit_evidence", "node_criticality", "epss", "cvss", "ai_judgment", "host_count"]
    assert "cve_risk" in scoring.normalize_options({"enabled_signals": legacy})["enabled_signals"]
    # ...but a deliberate switch-off made since is respected.
    off = scoring.normalize_options({"enabled_signals": ["exploit_evidence"],
                                     "known_signals": list(scoring.SIGNAL_KEYS)})
    assert off["enabled_signals"] == ["exploit_evidence"]


def test_unproven_finding_cannot_reach_critical_by_arithmetic():
    worst_unproven = scoring.compute_score(scoring.ScoreInput(
        exprt_rating="CRITICAL", node_criticality=10, host_count=10**6))
    assert worst_unproven.score == pytest.approx(70)
    assert worst_unproven.bucket == "high"


def test_node_criticality_reason_is_shown_in_the_breakdown():
    result = _score(node_criticality_reason="telecom catalog: HSS")
    assert _points(result, "node_criticality").detail == "5/10 - telecom catalog: HSS"


def test_compensating_control_scales_the_score_and_is_capped():
    base = _score(evidence={"cisa_kev"})
    reduced = _score(evidence={"cisa_kev"}, control_reduction=0.3)
    assert reduced.base_score == base.score
    assert reduced.score == pytest.approx(base.score * 0.7, abs=0.01)
    assert reduced.control_reduction == 0.3
    capped = _score(evidence={"cisa_kev"}, control_reduction=0.95)
    assert capped.control_reduction == scoring.DEFAULT_OPTIONS["max_control_reduction"]


@pytest.mark.parametrize(
    "status, tier",
    [(90, "cs_actively_used"), (60, "cs_easily_accessible"), (30, "cs_exploit_available")],
)
def test_exploit_status_maps_to_one_evidence_tier(status, tier):
    assert _evidence_set(Signals(cs_exploit_status=status), None, True) == {tier}


def test_unproven_or_absent_status_is_not_evidence():
    assert _evidence_set(Signals(cs_exploit_status=0), None, True) == set()
    assert _evidence_set(Signals(), None, True) == set()
    assert not Signals(cs_exploit_status=0).has_feed_exploitation


def test_crowdstrike_evidence_respects_the_public_exploit_tier_switch():
    assert _evidence_set(Signals(cs_exploit_status=90), None, False) == set()


def test_telecom_intel_is_evidence_even_with_public_feeds_switched_off():
    signals = Signals(telecom_campaign=True, telecom_weakness=True)
    assert _evidence_set(signals, None, False) == {"telecom_campaign", "telecom_weakness"}
    assert {"telecom_campaign", "telecom_weakness"} <= set(_tags_for(signals))


def test_floors():
    assert _bucket_floor(Signals(cs_exploit_status=90)) == "high"
    assert _bucket_floor(Signals(cs_telecom_actors=["LIMINAL PANDA"])) == "high"
    assert _bucket_floor(Signals(telecom_campaign=True)) == "high"
    assert _bucket_floor(Signals(telecom_weakness=True)) == "medium"
    assert _bucket_floor(Signals(cs_exploit_status=60)) is None
    assert "crowdstrike_actively_used" in _tags_for(Signals(cs_exploit_status=90))


def test_telecom_tiers_outrank_a_public_exploit():
    tiers = scoring.DEFAULT_EVIDENCE_TIERS
    assert tiers["telecom_campaign"] > tiers["weaponized_exploit"] > tiers["telecom_weakness"]
    assert tiers["telecom_weakness"] > tiers["public_poc"]
    assert scoring.strongest_evidence({"telecom_threat_actor", "public_poc"}, tiers)[0] == (
        "telecom_threat_actor"
    )


def test_exploited_in_the_wild_on_a_critical_node_floors_at_critical():
    used = Signals(cs_exploit_status=90)
    assert _floor_for_node(_bucket_floor(used), used, 9, 8) == "critical"
    assert _floor_for_node(_bucket_floor(used), used, 2, 8) == "high"  # the printer
    kev = Signals(is_kev=True)
    assert _floor_for_node(_bucket_floor(kev), kev, 8, 8) == "critical"
    campaign = Signals(telecom_campaign=True)
    assert _floor_for_node(_bucket_floor(campaign), campaign, 8, 8) == "critical"


def test_public_exploit_alone_does_not_escalate_on_a_critical_node():
    weaponized = Signals(exploit_available=True, exploit_sources=["metasploit"], cvss_v3=9.0)
    assert _floor_for_node(_bucket_floor(weaponized), weaponized, 10, 8) == "high"
    assert _floor_for_node(None, Signals(), 10, 8) is None


def test_critical_node_floor_can_be_switched_off():
    used = Signals(cs_exploit_status=90)
    assert _floor_for_node("high", used, 10, 0) == "high"
    assert scoring.normalize_options({"critical_node_floor": 99})["critical_node_floor"] == 10
