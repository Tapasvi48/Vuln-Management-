"""Deterministic weighted risk scoring - the arithmetic half of prioritization.

Four questions, four signals, each normalized to 0..1, multiplied by an admin-set weight and
summed into a 0..100 score:

  exploit_evidence  - is anyone actually exploiting it, or able to?
  cve_risk          - how dangerous is the CVE itself?
  node_criticality  - how much does the node it sits on matter (telecom context)?
  host_count        - how many nodes carry it?

Pure functions, no DB and no network: the caller gathers the inputs (see
app/prioritization/pipeline.py) and this module does the maths.

Why cve_risk is one signal and not three
----------------------------------------
CrowdStrike's ExPRT rating is itself built from CVSS, exploit prediction and exploit status.
Scoring ExPRT *and* EPSS *and* CVSS counts the same facts three times and lets a CVE's own
attributes swamp the node it is on. So cve_risk uses exactly one source per finding:

  * ExPRT, when CrowdStrike has rated any of the finding's CVEs;
  * otherwise a blend of EPSS percentile and CVSS base score - the public equivalents.

"CrowdStrike has no rating" is the normal case for CVEs on network elements with no Falcon
sensor. It is missing data, not low risk, which is why the fallback exists rather than a zero.

Why EPSS uses percentile, not the raw score
-------------------------------------------
Raw EPSS is heavily skewed - most CVEs sit below 0.01 - so it gives almost no separation.
The percentile spreads the same ordering across 0..1.

Why host count is logarithmic
-----------------------------
Linear weighting lets a trivial finding on 3000 hosts outrank an exploited RCE on two HSS
nodes. log10 scaling makes 200 hosts roughly twice one host, saturating at host_count_cap.

Compensating controls
---------------------
A control that genuinely lowers the risk (signalling firewall in front, service disabled,
management-plane only) scales the final score down by its stated percentage. Reductions from
several controls do not stack - the largest applies - and the total is capped so a control
can lower a finding's rank but never erase it.
"""

import math
from dataclasses import dataclass, field

# Signal keys, in the order the UI presents them. Every weight map is validated against this
# set so a typo in a stored setting surfaces immediately instead of silently scoring 0.
SIGNAL_KEYS = (
    "exploit_evidence",
    "cve_risk",
    "node_criticality",
    "host_count",
)

SIGNAL_LABELS = {
    "exploit_evidence": "Exploit evidence",
    "cve_risk": "CVE risk",
    "node_criticality": "Node criticality",
    "host_count": "Hosts affected",
}

SIGNAL_HELP = {
    "exploit_evidence": "Is it being exploited, or is an exploit available? Strongest source wins.",
    "cve_risk": "CrowdStrike ExPRT rating. Without one, EPSS and CVSS are used instead.",
    "node_criticality": "How important the affected node is, 1-10, from the telecom catalog.",
    "host_count": "How many hosts carry it, log-scaled.",
}

# Points out of 100. The three questions that decide risk share the score evenly; blast
# radius is a tie-breaker.
DEFAULT_WEIGHTS = {
    "exploit_evidence": 30,
    "cve_risk": 30,
    "node_criticality": 30,
    "host_count": 10,
}

# Retained only because stored configs and older callers still pass it; scoring ignores it.
DEFAULT_NO_EVIDENCE_WEIGHTS = dict(DEFAULT_WEIGHTS)

# How strongly each kind of evidence counts, 0..1. The strongest applicable tier wins - they
# are not additive, since "in KEV and has a PoC" is not meaningfully worse than "in KEV".
EVIDENCE_TIER_KEYS = (
    "active_exploitation",
    "cs_actively_used",
    "cisa_kev",
    "telecom_campaign",
    "telecom_threat_actor",
    "vulncheck_kev",
    "weaponized_exploit",
    "cs_easily_accessible",
    "telecom_weakness",
    "public_poc",
    "cs_exploit_available",
    "nvd_poc",
)

EVIDENCE_TIER_LABELS = {
    "active_exploitation": "Active exploitation observed (GreyNoise)",
    "cs_actively_used": "Actively used in the wild (CrowdStrike)",
    "cisa_kev": "In CISA KEV catalog",
    "telecom_campaign": "Used in intrusions against telecom operators",
    "telecom_threat_actor": "Used by a telecom-targeting adversary (CrowdStrike)",
    "vulncheck_kev": "In VulnCheck KEV catalog",
    "weaponized_exploit": "Weaponized public exploit (Metasploit, ExploitDB)",
    "cs_easily_accessible": "Exploit easily accessible (CrowdStrike)",
    "telecom_weakness": "Telecom weak-configuration pattern",
    "public_poc": "Proof of concept available",
    "cs_exploit_available": "Exploit available (CrowdStrike)",
    "nvd_poc": "Exploit reference linked (NVD, CIRCL)",
}

# The two telecom tiers rank with the KEV tiers: "this has been used to break into an
# operator" is more specific to this estate than a catalog that covers every industry.
# telecom_weakness covers findings with no CVE at all (default credentials, SNMP "public",
# telnet on a network element) - attackers use these directly, no exploit required.
DEFAULT_EVIDENCE_TIERS = {
    "active_exploitation": 1.0,
    "cs_actively_used": 0.95,
    "cisa_kev": 0.9,
    "telecom_campaign": 0.9,
    "telecom_threat_actor": 0.85,
    "vulncheck_kev": 0.8,
    "weaponized_exploit": 0.65,
    "cs_easily_accessible": 0.65,
    "telecom_weakness": 0.55,
    "public_poc": 0.45,
    "cs_exploit_available": 0.45,
    "nvd_poc": 0.3,
}

# Score at or above which a group lands in each bucket; below the last is "low". Set against
# what findings can reach: with no exploit evidence the ceiling is 70, so an unproven finding
# tops out at High, and Critical needs evidence (or a floor - see pipeline._bucket_floor).
DEFAULT_BUCKET_THRESHOLDS = {
    "critical": 80.0,
    "high": 60.0,
    "medium": 35.0,
}

# Risk score at or above which a vulnerability counts as "prioritized".
DEFAULT_PRIORITIZE_THRESHOLD = 35.0

DEFAULT_OPTIONS = {
    # Host count at which the blast-radius term saturates at 1.0.
    "host_count_cap": 500,
    # Prefer EPSS percentile over the raw probability when FIRST.org supplied one.
    "use_epss_percentile": True,
    # Unused; kept so stored configs that carry it still validate.
    "redistribute_when_no_evidence": True,
    # "adjust" - an SOP match shifts the computed bucket, bounded by sop_max_bucket_shift.
    # "override" - the rule sets the bucket outright.
    "sop_mode": "adjust",
    "sop_max_bucket_shift": 1,
    # Extra evidence strength (0..1) when several of a finding's CVEs carry evidence.
    "evidence_cluster_boost_max": 0.25,
    # Which signals take part in the score.
    "enabled_signals": list(SIGNAL_KEYS),
    "known_signals": list(SIGNAL_KEYS),
    "prioritize_threshold": DEFAULT_PRIORITIZE_THRESHOLD,
    # Without an ExPRT rating, cve_risk = share * EPSS + (1 - share) * CVSS.
    "fallback_epss_share": 0.5,
    # Node criticality at or above which a vulnerability exploited in the wild is floored at
    # Critical rather than High. 0 switches the rule off.
    "critical_node_floor": 8,
    # The most a compensating control (or several) may take off a score, as a fraction.
    "max_control_reduction": 0.5,
}

SOP_MODES = ("adjust", "override")

BUCKETS = ["critical", "high", "medium", "low"]
_BUCKET_RANK = {bucket: rank for rank, bucket in enumerate(BUCKETS)}

NEUTRAL_CRITICALITY = 0.5  # what an unweighted node type scores

# What each ExPRT rating earns of cve_risk. Unevenly spaced on purpose: CrowdStrike rates the
# large majority of CVEs Low or Medium, so the separation that matters is above those.
EXPRT_NORMALIZED = {"CRITICAL": 1.0, "HIGH": 0.75, "MEDIUM": 0.4, "LOW": 0.1}

# Evidenced-CVE count at which the cluster boost reaches its cap.
_CLUSTER_FULL_AT = 9


@dataclass
class ScoreInput:
    """Normalized-ready inputs for one vulnerability group (or dedup_key)."""

    epss_score: float | None = None
    epss_percentile: float | None = None
    cvss_v3: float | None = None
    # CrowdStrike ExPRT rating (CRITICAL/HIGH/MEDIUM/LOW); None = CrowdStrike has no rating.
    exprt_rating: str | None = None
    node_criticality: int | None = None  # 1..10
    # Where that number came from, shown in the breakdown so it is traceable.
    node_criticality_reason: str | None = None
    host_count: int = 0
    # Which evidence tiers apply, e.g. {"cisa_kev", "public_poc"}.
    evidence: set[str] = field(default_factory=set)
    # How many distinct CVEs behind this finding carry exploitation evidence.
    evidence_cve_count: int = 0
    # Largest reduction among the compensating controls that apply, 0..1.
    control_reduction: float = 0.0
    # Accepted and ignored: the AI risk signal was removed. Kept so the sandbox assessor,
    # which still records the model's opinion for display, can pass them without a change.
    ai_risk_score: int | None = None
    ai_exploitability_score: float | None = None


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
    score: float  # 0..100, after compensating controls
    bucket: str
    contributions: list[SignalContribution]
    weights_used: dict[str, float]
    evidence_tier: str | None  # strongest applicable tier, or None
    evidence_strength: float  # 0..1
    # Score before compensating controls, and the fraction they removed.
    base_score: float = 0.0
    control_reduction: float = 0.0
    # "exprt" or "epss_cvss" - which source cve_risk used.
    cve_risk_source: str = "epss_cvss"


def normalize_weights(
    weights: dict[str, float] | None, base: dict[str, float] | None = None
) -> dict[str, float]:
    """Fills in missing keys from `base` and drops unknown ones (including the retired
    epss / cvss / ai_judgment / crowdstrike_exprt keys of older stored configs).

    Weights are not rescaled here; compute_score rescales the enabled set to 100.
    """
    merged = dict(base if base is not None else DEFAULT_WEIGHTS)
    for key, value in (weights or {}).items():
        if key in merged:
            try:
                merged[key] = max(0.0, float(value))
            except (TypeError, ValueError):
                continue
    return merged


WEIGHT_TOTAL = 100.0


def _rescale_to_total(weights: dict[str, float], total: float) -> dict[str, float]:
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


def _clamped(value, default, low, high, cast=float):
    try:
        return max(low, min(high, cast(value)))
    except (TypeError, ValueError):
        return default


def normalize_options(options: dict | None) -> dict:
    raw = options or {}
    merged = dict(DEFAULT_OPTIONS)
    merged.update({k: v for k, v in raw.items() if k in DEFAULT_OPTIONS})
    d = DEFAULT_OPTIONS
    merged["host_count_cap"] = _clamped(merged["host_count_cap"], d["host_count_cap"], 2, 10**7, int)
    if merged["sop_mode"] not in SOP_MODES:
        merged["sop_mode"] = d["sop_mode"]
    merged["sop_max_bucket_shift"] = _clamped(
        merged["sop_max_bucket_shift"], d["sop_max_bucket_shift"], 0, 3, int
    )
    merged["evidence_cluster_boost_max"] = _clamped(
        merged["evidence_cluster_boost_max"], d["evidence_cluster_boost_max"], 0.0, 0.5
    )
    merged["prioritize_threshold"] = _clamped(
        merged["prioritize_threshold"], d["prioritize_threshold"], 0.0, 100.0
    )
    merged["fallback_epss_share"] = _clamped(
        merged["fallback_epss_share"], d["fallback_epss_share"], 0.0, 1.0
    )
    merged["critical_node_floor"] = _clamped(
        merged["critical_node_floor"], d["critical_node_floor"], 0, 10, int
    )
    merged["max_control_reduction"] = _clamped(
        merged["max_control_reduction"], d["max_control_reduction"], 0.0, 0.9
    )

    stored = raw.get("enabled_signals")
    enabled = [k for k in SIGNAL_KEYS if k in set(stored or ())]
    # A list saved before a signal existed cannot have chosen to switch it off: anything the
    # saved list did not know about (known_signals) is on.
    known = raw.get("known_signals")
    if stored:
        known_set = set(known) if isinstance(known, list) else set()
        enabled += [k for k in SIGNAL_KEYS if k not in known_set and k not in enabled]
    merged["enabled_signals"] = [k for k in SIGNAL_KEYS if k in enabled] or list(SIGNAL_KEYS)
    merged["known_signals"] = list(SIGNAL_KEYS)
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
    """The single highest-scoring applicable tier. Tiers do not stack."""
    applicable = [(key, tiers[key]) for key in evidence if key in tiers]
    if not applicable:
        return None, 0.0
    return max(applicable, key=lambda kv: kv[1])


def _norm_host_count(host_count: int, cap: int) -> float:
    if host_count <= 0:
        return 0.0
    return min(1.0, math.log10(1 + host_count) / math.log10(1 + cap))


def _norm_epss(inp: ScoreInput, use_percentile: bool) -> tuple[float | None, str]:
    if use_percentile and inp.epss_percentile is not None:
        return min(1.0, max(0.0, inp.epss_percentile)), f"EPSS percentile {inp.epss_percentile:.2f}"
    if inp.epss_score is not None:
        return min(1.0, max(0.0, inp.epss_score)), f"EPSS {inp.epss_score:.3f}"
    return None, "no EPSS"


def cve_risk(inp: ScoreInput, opts: dict) -> tuple[float, str, str]:
    """(normalized 0..1, detail text, source) for the cve_risk signal - see module docstring.

    With neither EPSS nor CVSS the finding has no CVE data at all (a configuration finding);
    it scores 0 here and is carried by evidence and node criticality instead.
    """
    rating = (inp.exprt_rating or "").strip().upper()
    if rating in EXPRT_NORMALIZED:
        return EXPRT_NORMALIZED[rating], f"ExPRT {rating.capitalize()} (CrowdStrike)", "exprt"

    epss_norm, epss_detail = _norm_epss(inp, bool(opts["use_epss_percentile"]))
    cvss_norm = None if inp.cvss_v3 is None else min(1.0, max(0.0, inp.cvss_v3 / 10))
    cvss_detail = f"CVSS {inp.cvss_v3:.1f}" if inp.cvss_v3 is not None else "no CVSS"
    detail = f"no ExPRT - {cvss_detail}, {epss_detail}"
    if epss_norm is None and cvss_norm is None:
        return 0.0, "no CVE data", "epss_cvss"
    # One of the two missing: the other carries the whole signal rather than being halved.
    if epss_norm is None:
        return cvss_norm, detail, "epss_cvss"
    if cvss_norm is None:
        return epss_norm, detail, "epss_cvss"
    share = float(opts["fallback_epss_share"])
    return share * epss_norm + (1 - share) * cvss_norm, detail, "epss_cvss"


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
    """Limits how far an SOP rule may move the computed bucket, so a mis-scoped rule cannot
    bury a critical finding or inflate an informational one across the whole range."""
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
    no_evidence_weights: dict[str, float] | None = None,  # noqa: ARG001 - retired, ignored
    evidence_tiers: dict[str, float] | None = None,
    thresholds: dict[str, float] | None = None,
    options: dict | None = None,
) -> ScoreBreakdown:
    """Scores one finding 0..100 and returns the per-signal breakdown behind the number."""
    opts = normalize_options(options)
    tiers = normalize_evidence_tiers(evidence_tiers)
    thresholds = normalize_thresholds(thresholds)

    tier_key, evidence_strength = strongest_evidence(inp.evidence, tiers)

    # Several independently-evidenced CVEs behind one finding is a stronger signal than one:
    # a linear ramp to evidence_cluster_boost_max at _CLUSTER_FULL_AT, never above 1.0.
    cluster_boost = 0.0
    if evidence_strength > 0 and inp.evidence_cve_count > 1:
        cap = float(opts["evidence_cluster_boost_max"])
        fraction = min(1.0, (inp.evidence_cve_count - 1) / (_CLUSTER_FULL_AT - 1))
        cluster_boost = min(cap * fraction, 1.0 - evidence_strength)
        evidence_strength += cluster_boost

    # Disabled signals contribute 0; the enabled ones are rescaled to total 100, so the
    # numbers an admin types are relative importances and a score is always out of 100.
    active = normalize_weights(weights)
    enabled = set(opts["enabled_signals"])
    active = {key: (value if key in enabled else 0.0) for key, value in active.items()}
    active = _rescale_to_total(active, WEIGHT_TOTAL)

    criticality_norm = (
        NEUTRAL_CRITICALITY
        if inp.node_criticality is None
        else min(1.0, max(0.0, (inp.node_criticality - 1) / 9))
    )
    cve_norm, cve_detail, cve_source = cve_risk(inp, opts)
    hosts_norm = _norm_host_count(inp.host_count, int(opts["host_count_cap"]))

    normalized = {
        "exploit_evidence": evidence_strength,
        "cve_risk": cve_norm,
        "node_criticality": criticality_norm,
        "host_count": hosts_norm,
    }
    details = {
        "exploit_evidence": (
            EVIDENCE_TIER_LABELS.get(tier_key, tier_key) if tier_key else "none found"
        )
        + (f" (+{inp.evidence_cve_count} evidenced CVEs)" if cluster_boost > 0 else ""),
        "cve_risk": cve_detail,
        "node_criticality": (
            (f"{inp.node_criticality}/10" if inp.node_criticality is not None else "unrated")
            + (f" - {inp.node_criticality_reason}" if inp.node_criticality_reason else "")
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

    base_score = min(100.0, max(0.0, sum(c.points for c in contributions)))
    reduction = min(
        float(opts["max_control_reduction"]), max(0.0, float(inp.control_reduction or 0.0))
    )
    score = base_score * (1 - reduction)
    return ScoreBreakdown(
        score=round(score, 2),
        bucket=bucket_for_score(score, thresholds),
        contributions=contributions,
        weights_used=active,
        evidence_tier=tier_key,
        evidence_strength=evidence_strength,
        base_score=round(base_score, 2),
        control_reduction=reduction,
        cve_risk_source=cve_source,
    )
