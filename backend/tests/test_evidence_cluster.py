"""The evidence-cluster boost: a finding spanning several independently-evidenced CVEs scores
higher on the exploit_evidence axis than a single evidenced CVE, bounded by the
evidence_cluster_boost_max option and never applied when nothing is evidenced."""

import pytest

from app.prioritization import scoring


def _score(evidence: set[str], evidence_cve_count: int, boost: float = 0.25) -> scoring.ScoreBreakdown:
    return scoring.compute_score(
        scoring.ScoreInput(evidence=evidence, evidence_cve_count=evidence_cve_count),
        options={"evidence_cluster_boost_max": boost},
    )


def test_single_evidenced_cve_gets_no_boost():
    scored = _score({"nvd_poc"}, evidence_cve_count=1)
    assert scored.evidence_strength == scoring.DEFAULT_EVIDENCE_TIERS["nvd_poc"]  # 0.3, unchanged


def test_cluster_boost_scales_with_evidenced_cve_count():
    # The boost now ramps with the count: more evidenced CVEs -> bigger boost, up to the cap.
    single = _score({"nvd_poc"}, evidence_cve_count=1)
    few = _score({"nvd_poc"}, evidence_cve_count=3)
    many = _score({"nvd_poc"}, evidence_cve_count=9)
    assert few.evidence_strength > single.evidence_strength
    assert many.evidence_strength > few.evidence_strength
    assert many.score > few.score > single.score
    # count=9 reaches the full cap (0.25) on top of nvd_poc's 0.3.
    assert many.evidence_strength == round(single.evidence_strength + 0.25, 3)
    # count=3 earns a linear fraction ((3-1)/(9-1) = 0.25) of the cap.
    assert few.evidence_strength == pytest.approx(0.3 + 0.25 * 0.25)
    assert "3 evidenced CVEs" in few.contributions[0].detail


def test_cluster_boost_bounded_by_option():
    # At the full-boost count the cap governs the ceiling.
    modest = _score({"nvd_poc"}, evidence_cve_count=9, boost=0.1)
    full = _score({"nvd_poc"}, evidence_cve_count=9, boost=0.25)
    assert modest.evidence_strength == round(0.4, 3)
    assert full.evidence_strength == round(0.55, 3)


def test_cluster_boost_never_exceeds_one():
    # A near-max tier has little headroom; the boost is clamped so strength never crosses 1.0.
    scored = _score({"active_exploitation"}, evidence_cve_count=20, boost=0.5)
    assert scored.evidence_strength == 1.0


def test_cluster_of_unproven_cves_gets_no_boost():
    scored = _score(set(), evidence_cve_count=4)
    assert scored.evidence_strength == 0.0 and scored.evidence_tier is None
