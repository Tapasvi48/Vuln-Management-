"""Deterministic weighted risk scoring - the arithmetic half of prioritization.

Every signal the platform knows about a vulnerability is normalized to 0..1, multiplied by an
admin-configurable weight, and summed into a 0..100 risk score. Pure functions, no DB and no
network: the caller gathers the signals (see app/prioritization/pipeline.py) and this module
just does the maths, so the whole thing is cheap enough to run over every group in a scan
without an LLM call per item.

Why weights are split into two sets
-----------------------------------
`exploit_evidence` is the strongest predictor of real-world attack, but when no feed and no
model has anything to say about a CVE the term measures nothing - leaving it at 30% would
silently compress every unproven finding into the same narrow band. `NO_EVIDENCE` weights
redistribute that share onto the environment signals (criticality, blast radius, CVSS), which
is the best available proxy once exploitation is unknown. Toggle with
options["redistribute_when_no_evidence"].

Why EPSS uses percentile, not the raw score
-------------------------------------------
Raw EPSS is heavily skewed - the large majority of CVEs sit below 0.01 - so using it directly
gives almost no separation across a scan's worth of findings. The percentile spreads the same
ordering across the full 0..1 range. Raw score is still the fallback when FIRST.org has not
supplied a percentile.

Why host count is logarithmic
-----------------------------
Blast radius matters, but linearly weighting it lets a trivial finding present on 3000 hosts
(an expired certificate, a banner disclosure) outrank an actively-exploited RCE on two domain
controllers. log10 scaling means 200 hosts scores roughly twice a single host rather than 200
times, and the cap saturates the term entirely past options["host_count_cap"].
"""

import math
from dataclasses import dataclass, field

# Signal keys, in the order the UI presents them. Every weight map is validated against this
# set so a typo in a stored setting surfaces immediately instead of silently scoring 0.
SIGNAL_KEYS = (
    "exploit_evidence",
    "node_criticality",
    "epss",
    "cvss",
    "ai_judgment",
    "host_count",
)

# Human-readable copy for the settings page - kept beside the maths so the two cannot drift.
SIGNAL_LABELS = {
    "exploit_evidence": "Exploit evidence",
    "node_criticality": "Node criticality",
    "epss": "EPSS (exploit probability)",
    "cvss": "CVSS v3 base score",
    "ai_judgment": "AI risk judgment",
    "host_count": "Host count (blast radius)",
}

SIGNAL_HELP = {
    "exploit_evidence": (
        "Confirmed exploitation from the intel feeds (GreyNoise active exploitation, CISA KEV, "
        "VulnCheck KEV, ExploitDB/Metasploit PoC) or, failing those, the model's own judgment. "
        "The single strongest predictor of real-world attack."
    ),
    "node_criticality": (
        "The 1-10 importance you assigned to this node type in the Node type criticality "
        "panel below. Unweighted node types score as neutral (0.5) rather than zero."
    ),
    "epss": (
        "FIRST.org's probability that the CVE is exploited in the next 30 days. Ranked by "
        "percentile where available, since raw EPSS is too skewed to separate findings."
    ),
    "cvss": (
        "Technical severity if exploited. Deliberately weighted below the exploitation signals: "
        "CVSS is a poor predictor of whether a vulnerability is actually attacked."
    ),
    "ai_judgment": (
        "The model's 0-100 opinion, blending its overall risk score and its exploitability "
        "estimate, from its own knowledge of the vulnerability class. Advisory - it nudges "
        "ordering rather than deciding it."
    ),
    "host_count": (
        "How many hosts carry the finding, log-scaled and capped. Keep this low: weighting "
        "blast radius too heavily floats ubiquitous low-severity findings to the top."
    ),
}

# Default contribution of each signal, in points out of 100.
DEFAULT_WEIGHTS = {
    "exploit_evidence": 30,
    "node_criticality": 20,
    "epss": 15,
    "cvss": 15,
    "ai_judgment": 10,
    "host_count": 10,
}

# Used instead of DEFAULT_WEIGHTS when nothing evidences exploitation - see module docstring.
DEFAULT_NO_EVIDENCE_WEIGHTS = {
    "exploit_evidence": 0,
    "node_criticality": 35,
    "epss": 15,
    "cvss": 22,
    "ai_judgment": 10,
    "host_count": 18,
}

# How strongly each kind of evidence counts, 0..1, feeding the exploit_evidence term. The
# strongest applicable tier wins - they are not additive, since "in KEV and has a PoC" is not
# meaningfully worse than "in KEV".
EVIDENCE_TIER_KEYS = (
    "active_exploitation",
    "cisa_kev",
    "vulncheck_kev",
    "weaponized_exploit",
    "public_poc",
    "llm_known_exploited",
    "nvd_poc",
    "llm_poc_likely",
)

EVIDENCE_TIER_LABELS = {
    "active_exploitation": "Active exploitation observed (GreyNoise)",
    "cisa_kev": "In CISA KEV catalog",
    "vulncheck_kev": "In VulnCheck KEV catalog",
    "weaponized_exploit": "Weaponized public exploit (Metasploit, ExploitDB)",
    "public_poc": "Proof-of-concept available (Nuclei, GitHub, trickest, Sploitus)",
    "llm_known_exploited": "Model believes it is exploited in the wild",
    "nvd_poc": "Reference links an exploit/PoC (NVD, CIRCL, AttackerKB)",
    "llm_poc_likely": "Model believes a public PoC is likely",
}

# A weaponized, ready-to-run public exploit (Metasploit/ExploitDB) is stronger evidence than a
# proof-of-concept (a Nuclei template or a GitHub PoC repo), which is why they are separate tiers
# rather than one "public_poc". Both sit below confirmed in-the-wild exploitation (KEV/GreyNoise).
DEFAULT_EVIDENCE_TIERS = {
    "active_exploitation": 1.0,
    "cisa_kev": 0.9,
    "vulncheck_kev": 0.8,
    "weaponized_exploit": 0.65,
    "public_poc": 0.45,
    "llm_known_exploited": 0.4,
    "nvd_poc": 0.3,
    "llm_poc_likely": 0.25,
}

# Score at or above which a group lands in each bucket. Descending; anything below the last
# threshold is "low".
DEFAULT_BUCKET_THRESHOLDS = {
    "critical": 85.0,
    "high": 70.0,
    "medium": 40.0,
}

# The risk score at or above which a vulnerability counts as "prioritized" on the
# vulnerabilities page's Prioritized tab. Independent of the bucket thresholds - it answers
# "is this worth acting on" rather than "how severe is it".
DEFAULT_PRIORITIZE_THRESHOLD = 40.0

DEFAULT_OPTIONS = {
    # Host count at which the blast-radius term saturates at 1.0.
    "host_count_cap": 500,
    # Prefer EPSS percentile over the raw probability when FIRST.org supplied one.
    "use_epss_percentile": True,
    # Swap to DEFAULT_NO_EVIDENCE_WEIGHTS when no evidence tier applies.
    "redistribute_when_no_evidence": True,
    # "adjust" - an SOP match shifts the severity anchor and is highlighted, then normal
    #            scoring proceeds (bounded by sop_max_bucket_shift).
    # "override" - legacy behaviour: an SOP match sets the bucket outright and wins.
    "sop_mode": "adjust",
    # In "adjust" mode, the most buckets an SOP rule may move the computed result.
    "sop_max_bucket_shift": 1,
    # Extra evidence strength (0..1) a finding earns when more than one of its resolved CVEs
    # carries exploitation evidence - an independent CVE cluster with evidence is a stronger
    # signal than a single evidenced CVE. Applies on top of the strongest tier, capped by this
    # value, never by itself pushing the score.
    "evidence_cluster_boost_max": 0.25,
    # Which signals take part in the score. A disabled signal contributes 0 regardless of
    # its weight - the on/off switch on the Scoring page.
    "enabled_signals": list(SIGNAL_KEYS),
    # Risk score at or above which a vulnerability counts as "prioritized".
    "prioritize_threshold": DEFAULT_PRIORITIZE_THRESHOLD,
}

SOP_MODES = ("adjust", "override")

# critical=0 ... low=3, matching app/prioritization/ollama_scorer.py::BUCKETS.
BUCKETS = ["critical", "high", "medium", "low"]
_BUCKET_RANK = {bucket: rank for rank, bucket in enumerate(BUCKETS)}

NEUTRAL_CRITICALITY = 0.5  # what an unweighted node type scores

# Number of independently-evidenced CVEs at which the cluster boost reaches its full cap. Below
# this the boost ramps linearly with the count, so "10 CVEs have a PoC" outscores "2 do".
_CLUSTER_FULL_AT = 9


@dataclass
class ScoreInput:
    """Normalized-ready signals for one vulnerability group (or dedup_key)."""

    epss_score: float | None = None
    epss_percentile: float | None = None
    cvss_v3: float | None = None
    node_criticality: int | None = None  # 1..10 as set on the Scoring settings page
    host_count: int = 0
    ai_risk_score: int | None = None  # 0..100 from the model
    ai_exploitability_score: float | None = None  # 0..100 from the model, fine-grained
    # Which evidence tiers apply, e.g. {"cisa_kev", "public_poc"}.
    evidence: set[str] = field(default_factory=set)
    # How many distinct CVEs behind this finding carry exploitation evidence. 1 in the common
    # single-CVE case; >1 earns the evidence_cluster_boost_max bump (a cluster of independently
    # evidenced CVEs is a stronger signal than one). 0 means "no CVE has evidence".
    evidence_cve_count: int = 0


@dataclass
class SignalContribution:
    """One row of the "why did it score that" breakdown shown in the UI."""

    key: str
    label: str
    weight: float  # points available to this signal
    normalized: float  # 0..1 - how much of it this finding earned
    points: float  # weight * normalized
    detail: str  # the raw value, for display


@dataclass
class ScoreBreakdown:
    score: float  # 0..100
    bucket: str
    contributions: list[SignalContribution]
    weights_used: dict[str, float]
    evidence_tier: str | None  # strongest applicable tier, or None
    evidence_strength: float  # 0..1


def normalize_weights(
    weights: dict[str, float] | None, base: dict[str, float] | None = None
) -> dict[str, float]:
    """Fills in missing keys from `base` (DEFAULT_WEIGHTS unless given) and drops unknown ones.

    `base` matters: the no-evidence weight set must fall back to DEFAULT_NO_EVIDENCE_WEIGHTS,
    not to the normal defaults, or a partially-configured map would silently inherit the wrong
    redistribution.

    Weights are NOT rescaled to sum to 100 - an admin who wants the signals to total 80 or 120
    gets exactly that, and the resulting score is clamped at 100. Rescaling silently would make
    the numbers on the settings page not match the numbers used.
    """
    merged = dict(base if base is not None else DEFAULT_WEIGHTS)
    for key, value in (weights or {}).items():
        if key in merged:
            try:
                merged[key] = max(0.0, float(value))
            except (TypeError, ValueError):
                continue
    return merged


#: The scale every score is expressed on. Weights are rescaled to this before use, so the
#: numbers an admin types are relative importances rather than absolute points.
WEIGHT_TOTAL = 100.0


def _rescale_to_total(weights: dict[str, float], total: float) -> dict[str, float]:
    """Scales `weights` so they sum to `total`, preserving their proportions.

    Returns the input unchanged when everything is zero - there is nothing to scale, and the
    finding correctly scores 0 rather than dividing by zero.
    """
    current = sum(weights.values())
    if current <= 0:
        return weights
    factor = total / current
    return {key: value * factor for key, value in weights.items()}


def normalize_evidence_tiers(tiers: dict[str, float] | None) -> dict[str, float]:
    merged = dict(DEFAULT_EVIDENCE_TIERS)
    for key, value in (tiers or {}).items():
        if key in merged:
            try:
                merged[key] = min(1.0, max(0.0, float(value)))
            except (TypeError, ValueError):
                continue
    return merged


def normalize_options(options: dict | None) -> dict:
    merged = dict(DEFAULT_OPTIONS)
    merged.update({k: v for k, v in (options or {}).items() if k in DEFAULT_OPTIONS})
    try:
        merged["host_count_cap"] = max(2, int(merged["host_count_cap"]))
    except (TypeError, ValueError):
        merged["host_count_cap"] = DEFAULT_OPTIONS["host_count_cap"]
    if merged["sop_mode"] not in SOP_MODES:
        merged["sop_mode"] = DEFAULT_OPTIONS["sop_mode"]
    try:
        merged["sop_max_bucket_shift"] = max(0, min(3, int(merged["sop_max_bucket_shift"])))
    except (TypeError, ValueError):
        merged["sop_max_bucket_shift"] = DEFAULT_OPTIONS["sop_max_bucket_shift"]
    try:
        merged["evidence_cluster_boost_max"] = min(0.5, max(0.0, float(merged["evidence_cluster_boost_max"])))
    except (TypeError, ValueError):
        merged["evidence_cluster_boost_max"] = DEFAULT_OPTIONS["evidence_cluster_boost_max"]
    merged["enabled_signals"] = [
        key for key in SIGNAL_KEYS if key in set((options or {}).get("enabled_signals") or ())
    ] or list(DEFAULT_OPTIONS["enabled_signals"])
    try:
        merged["prioritize_threshold"] = min(
            100.0, max(0.0, float(merged["prioritize_threshold"]))
        )
    except (TypeError, ValueError):
        merged["prioritize_threshold"] = DEFAULT_OPTIONS["prioritize_threshold"]
    return merged


def normalize_thresholds(thresholds: dict[str, float] | None) -> dict[str, float]:
    """Keeps thresholds strictly descending so bucket_for_score cannot produce a hole."""
    merged = dict(DEFAULT_BUCKET_THRESHOLDS)
    for key, value in (thresholds or {}).items():
        if key in merged:
            try:
                merged[key] = min(100.0, max(0.0, float(value)))
            except (TypeError, ValueError):
                continue
    if merged["high"] >= merged["critical"]:
        merged["high"] = max(0.0, merged["critical"] - 1)
    if merged["medium"] >= merged["high"]:
        merged["medium"] = max(0.0, merged["high"] - 1)
    return merged


def strongest_evidence(
    evidence: set[str], tiers: dict[str, float]
) -> tuple[str | None, float]:
    """The single highest-scoring applicable tier. Tiers do not stack - see DEFAULT_EVIDENCE_TIERS."""
    applicable = [(key, tiers[key]) for key in evidence if key in tiers]
    if not applicable:
        return None, 0.0
    return max(applicable, key=lambda kv: kv[1])


def _norm_host_count(host_count: int, cap: int) -> float:
    if host_count <= 0:
        return 0.0
    return min(1.0, math.log10(1 + host_count) / math.log10(1 + cap))


def _norm_epss(inp: ScoreInput, use_percentile: bool) -> tuple[float, str]:
    if use_percentile and inp.epss_percentile is not None:
        return min(1.0, max(0.0, inp.epss_percentile)), f"percentile {inp.epss_percentile:.3f}"
    if inp.epss_score is not None:
        return min(1.0, max(0.0, inp.epss_score)), f"score {inp.epss_score:.4f}"
    return 0.0, "no EPSS data"


def bucket_for_score(score: float, thresholds: dict[str, float]) -> str:
    if score >= thresholds["critical"]:
        return "critical"
    if score >= thresholds["high"]:
        return "high"
    if score >= thresholds["medium"]:
        return "medium"
    return "low"


def shift_bucket(bucket: str, steps: int) -> str:
    """Moves a bucket by `steps` levels; positive is more severe. Clamped to the bucket list."""
    rank = _BUCKET_RANK.get(bucket, _BUCKET_RANK["medium"]) - steps
    return BUCKETS[min(len(BUCKETS) - 1, max(0, rank))]


def clamp_bucket_shift(computed: str, target: str, max_shift: int) -> str:
    """Limits how far an SOP rule may move the computed bucket.

    In "adjust" mode an SOP rule expresses intent ("treat this as high"), but a mis-scoped rule
    must not be able to bury a critical finding or inflate an informational one across the whole
    range - so the move is capped at max_shift levels from what the signals actually produced.
    """
    if max_shift <= 0:
        return computed
    computed_rank = _BUCKET_RANK.get(computed, _BUCKET_RANK["medium"])
    target_rank = _BUCKET_RANK.get(target, computed_rank)
    delta = target_rank - computed_rank
    if abs(delta) <= max_shift:
        return target
    capped = computed_rank + (max_shift if delta > 0 else -max_shift)
    return BUCKETS[min(len(BUCKETS) - 1, max(0, capped))]


def compute_score(
    inp: ScoreInput,
    *,
    weights: dict[str, float] | None = None,
    no_evidence_weights: dict[str, float] | None = None,
    evidence_tiers: dict[str, float] | None = None,
    thresholds: dict[str, float] | None = None,
    options: dict | None = None,
) -> ScoreBreakdown:
    """Scores one finding 0..100 and returns the per-signal breakdown behind the number.

    The breakdown is not debug output - the settings page and the group detail view both render
    it, so an analyst can see exactly which signal carried a finding to the top.
    """
    opts = normalize_options(options)
    tiers = normalize_evidence_tiers(evidence_tiers)
    thresholds = normalize_thresholds(thresholds)

    tier_key, evidence_strength = strongest_evidence(inp.evidence, tiers)

    # The model's numeric exploitability estimate modulates its coarse tier, so two findings the
    # model buckets identically ("poc likely") still separate on how confident it is. Bounded to
    # 25%-100% of the tier ceiling: AI evidence never outranks a confirmed feed tier.
    if (
        tier_key in ("llm_poc_likely", "llm_known_exploited")
        and inp.ai_exploitability_score is not None
    ):
        confidence = min(1.0, max(0.0, inp.ai_exploitability_score / 100))
        evidence_strength = tiers[tier_key] * (0.25 + 0.75 * confidence)

    # A finding spanning several independently-evidenced CVEs is stronger than a single
    # evidenced CVE, and the MORE such CVEs the stronger: a finding where ten CVEs each carry a
    # PoC is a bigger signal than one where two do. The boost therefore scales with the count -
    # a linear ramp reaching the full evidence_cluster_boost_max at _CLUSTER_FULL_AT evidenced
    # CVEs - bounded by that cap and never pushing strength above 1.0. Only applies when there is
    # evidence at all: a cluster of unproven CVEs is still unproven.
    cluster_boost = 0.0
    if evidence_strength > 0 and inp.evidence_cve_count > 1:
        cap = float(opts["evidence_cluster_boost_max"])
        fraction = min(1.0, (inp.evidence_cve_count - 1) / (_CLUSTER_FULL_AT - 1))
        cluster_boost = min(cap * fraction, 1.0 - evidence_strength)
        evidence_strength += cluster_boost

    active = normalize_weights(weights)

    # Disabled signals contribute 0 regardless of weight (the on/off switch on Scoring).
    enabled = set(opts["enabled_signals"])
    if enabled != set(SIGNAL_KEYS):
        active = {key: (value if key in enabled else 0.0) for key, value in active.items()}

    # Rescale so the ENABLED signals total 100. Two consequences, both wanted:
    #   * the settings page can offer a plain 0-10 "importance" per signal - whatever scale
    #     an admin types is normalized here, so a score is always out of 100;
    #   * switching a signal off hands its share to the others, rather than capping every
    #     score at 100 minus that signal's weight.
    #
    # Note what this deliberately does NOT do: special-case a signal that measured zero. A
    # finding with no exploit evidence keeps the exploit term in its denominator and scores 0
    # on it, because "we checked the feeds and found nothing" is a real low value on a real
    # axis - not missing data. This replaced a second, separately-editable weight table and a
    # "redistribute when there is no exploit evidence" switch, which existed only to undo the
    # arithmetic; multiplying by a zeroed signal already gives zero.
    #
    # The trade-off is a ceiling, and it is why thresholds matter: with exploit_evidence at
    # 30% of the score, an unproven finding cannot exceed 70 however bad it is otherwise. Set
    # the bucket thresholds against the range findings can actually reach, or lower the
    # exploit weight - both are on the Risk scoring settings page.
    active = _rescale_to_total(active, WEIGHT_TOTAL)

    criticality_norm = (
        NEUTRAL_CRITICALITY
        if inp.node_criticality is None
        else min(1.0, max(0.0, (inp.node_criticality - 1) / 9))
    )
    epss_norm, epss_detail = _norm_epss(inp, bool(opts["use_epss_percentile"]))
    cvss_norm = 0.0 if inp.cvss_v3 is None else min(1.0, max(0.0, inp.cvss_v3 / 10))
    # The AI signal blends the model's overall risk score with its exploitability score (how
    # exploitable it believes the finding is), so the model's exploitability opinion is part of
    # the number, not just a tie-breaker on the LLM evidence tier. Either may be absent.
    _ai_values = [
        v for v in (inp.ai_risk_score, inp.ai_exploitability_score) if v is not None
    ]
    ai_norm = (
        min(1.0, max(0.0, (sum(_ai_values) / len(_ai_values)) / 100)) if _ai_values else 0.0
    )
    hosts_norm = _norm_host_count(inp.host_count, int(opts["host_count_cap"]))

    normalized = {
        "exploit_evidence": evidence_strength,
        "node_criticality": criticality_norm,
        "epss": epss_norm,
        "cvss": cvss_norm,
        "ai_judgment": ai_norm,
        "host_count": hosts_norm,
    }
    details = {
        "exploit_evidence": (
            EVIDENCE_TIER_LABELS.get(tier_key, tier_key) if tier_key else "no evidence"
        )
        + (
            f" (cluster: {inp.evidence_cve_count} evidenced CVEs)"
            if cluster_boost > 0
            else ""
        ),
        "node_criticality": (
            f"{inp.node_criticality}/10" if inp.node_criticality is not None else "unweighted"
        ),
        "epss": epss_detail,
        "cvss": f"{inp.cvss_v3:.1f}" if inp.cvss_v3 is not None else "unknown",
        "ai_judgment": (
            ", ".join(
                part
                for part in (
                    f"risk {inp.ai_risk_score}/100" if inp.ai_risk_score is not None else "",
                    f"exploitability {inp.ai_exploitability_score:.0f}/100"
                    if inp.ai_exploitability_score is not None
                    else "",
                )
                if part
            )
            or "not scored"
        ),
        "host_count": f"{inp.host_count} host(s)",
    }

    contributions = [
        SignalContribution(
            key=key,
            label=SIGNAL_LABELS[key],
            weight=active[key],
            normalized=normalized[key],
            points=active[key] * normalized[key],
            detail=details[key],
        )
        for key in SIGNAL_KEYS
    ]

    score = min(100.0, max(0.0, sum(c.points for c in contributions)))
    return ScoreBreakdown(
        score=round(score, 2),
        bucket=bucket_for_score(score, thresholds),
        contributions=contributions,
        weights_used=active,
        evidence_tier=tier_key,
        evidence_strength=evidence_strength,
    )
