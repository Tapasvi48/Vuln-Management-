"""Enrich a CVE set with the same feeds the main pipeline uses (NVD CVSS/CWE, EPSS, KEV,
exploit intel), aggregated the way score_dedup_key aggregates across a dedup_key's CVEs: max
CVSS, max EPSS, union of CWE/exploit sources/links, any-KEV, any-active-exploitation.

The sandbox is a live view: every feed is hit fresh on upload (force_live=True), never served
from a cache. The offline / cached-feed feature is intentionally left for later - callers that
want cache reads can pass force_live=False.

Live lookups are memoized per batch (LiveFeedCache): a batch refreshes the bulk exploit feeds
once and fetches NVD / EPSS / PoC-in-GitHub once per unique CVE, then every row reuses those
results. Without this, a 30-row upload would re-download the bulk feeds and re-hit the
rate-limited NVD endpoint once per row and look "stuck in enriching".
"""

from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from app.models.threat_intel import KevEntry
from app.prioritization.epss_client import get_epss_scores
from app.prioritization.exploit_intel import classify_sources, get_exploit_intel
from app.prioritization.nvd_client import get_cve_enrichment


@dataclass
class EnrichResult:
    max_cvss_v3: float | None = None
    cwe_ids: list[str] = field(default_factory=list)
    epss_score: float | None = None
    is_kev: bool = False
    exploit_sources: list[str] = field(default_factory=list)
    exploit_links: dict[str, list[str]] = field(default_factory=dict)
    in_vulncheck_kev: bool = False
    active_exploitation: bool = False
    # NVD lists an "Exploit"-tagged reference for one of the CVEs (weak evidence - it feeds
    # the nvd_poc tier, never the bucket floor).
    nvd_poc: bool = False
    # How many distinct CVEs behind this finding carry exploitation evidence at all. 1 is the
    # common single-CVE case; >1 (several independently-evidenced CVEs) earns the
    # evidence_cluster_boost bump on top of the strongest evidence tier.
    evidence_cve_count: int = 0
    # Per-CVE evidence for display: {CVE: {cvss_v3, cwe_ids, in_the_wild, weaponized, poc}} where
    # each tier is a list of {source, links}. Lets the UI attribute each feed/reference to the
    # exact CVE instead of showing one union across a multi-CVE finding.
    cve_evidence: dict = field(default_factory=dict)


@dataclass
class LiveFeedCache:
    """One batch's worth of live feed results, keyed by upper-cased CVE id.

    Every entry is fetched from the live source exactly once for the batch (the bulk exploit
    feeds refresh once at the first call) and then reused by each row that references the CVE.
    """

    enrichment: dict[str, object] = field(default_factory=dict)
    epss: dict[str, tuple[float, float]] = field(default_factory=dict)
    intel: dict[str, object] = field(default_factory=dict)
    bulk_refreshed: bool = False
    # CVEs already asked of the EPSS feed, whether or not it returned a score - a CVE with no
    # EPSS entry is not in `epss`, but it has still been looked up and must not be re-fetched.
    epss_seen: set[str] = field(default_factory=set)


def _is_kev(db: Session, cve_ids: list[str]) -> bool:
    upper = [c.upper() for c in cve_ids]
    return db.query(KevEntry).filter(KevEntry.cve_id.in_(upper)).count() > 0


def _kev_matched(db: Session, cve_ids: list[str]) -> set[str]:
    """The subset of `cve_ids` present in the KEV catalog, upper-cased.

    Needed for evidence_cve_count, which counts CVEs with any evidence: KEV membership is
    decided by the catalog rather than the per-CVE intel rows, so the two are unioned.
    """
    upper = {c.upper() for c in cve_ids}
    if not upper:
        return set()
    rows = db.query(KevEntry.cve_id).filter(KevEntry.cve_id.in_(upper)).all()
    return {r[0] for r in rows}


def enrich_cves(
    db: Session, cve_ids: list[str], *, force_live: bool = True, live: LiveFeedCache | None = None
) -> EnrichResult:
    result = EnrichResult()
    if not cve_ids:
        return result
    if live is None:
        live = LiveFeedCache()

    missing_enrichment = [c for c in cve_ids if c not in live.enrichment]
    if missing_enrichment:
        live.enrichment.update(
            get_cve_enrichment(
                db, missing_enrichment, fetch_missing=True, max_fetch=len(missing_enrichment),
                force=force_live,
            )
        )
    missing_epss = [c for c in cve_ids if c not in live.epss_seen]
    if missing_epss:
        live.epss.update(get_epss_scores(db, missing_epss, force=force_live))
        live.epss_seen.update(missing_epss)
    missing_intel = [c for c in cve_ids if c not in live.intel]
    if missing_intel:
        # refresh_bulk=False after the first call: the bulk feeds were downloaded once for this
        # batch and every subsequent row reuses them (per-CVE lookups stay live).
        live.intel.update(
            get_exploit_intel(
                db, missing_intel, force_live=force_live, refresh_bulk=not live.bulk_refreshed
            )
        )
        live.bulk_refreshed = True

    enrichment, epss, intel = live.enrichment, live.epss, live.intel
    cvss_values = [
        e.cvss_v3_score for e in enrichment.values() if getattr(e, "cvss_v3_score", None) is not None
    ]
    result.max_cvss_v3 = max(cvss_values) if cvss_values else None
    cwes: list[str] = []
    for e in enrichment.values():
        for cwe in getattr(e, "cwe_ids", []) or []:
            if cwe not in cwes:
                cwes.append(cwe)
    result.cwe_ids = cwes

    epss_scores = [s for (s, _p) in epss.values() if s is not None]
    result.epss_score = max(epss_scores) if epss_scores else None

    for i in intel.values():
        for src in i.exploit_sources:
            if src not in result.exploit_sources:
                result.exploit_sources.append(src)
        for src, urls in i.exploit_links.items():
            bucket = result.exploit_links.setdefault(src, [])
            for u in urls:
                if u not in bucket:
                    bucket.append(u)
        result.in_vulncheck_kev = result.in_vulncheck_kev or i.in_vulncheck_kev
        result.active_exploitation = result.active_exploitation or i.active_exploitation
        result.nvd_poc = result.nvd_poc or i.nvd_poc

    if cve_ids:
        result.exploit_links.setdefault("nvd", [f"https://nvd.nist.gov/vuln/detail/{c}" for c in cve_ids])
    result.is_kev = _is_kev(db, cve_ids)
    # Counted against THIS row's CVE set only, never the whole batch's union: the shared
    # LiveFeedCache holds every row's intel, but the cluster boost is about one finding.
    upper = {c.upper() for c in cve_ids}
    kev_matched = _kev_matched(db, cve_ids)
    result.evidence_cve_count = len(
        {cve for cve in upper if cve in intel and intel[cve].has_evidence} | kev_matched
    )
    result.cve_evidence = _build_cve_evidence(cve_ids, intel, enrichment, kev_matched)
    return result


def _build_cve_evidence(
    cve_ids: list[str],
    intel: dict[str, object],
    enrichment: dict[str, object],
    kev_matched: set[str],
) -> dict:
    """Per-CVE evidence for display, split into the three tiers (in_the_wild / weaponized / poc),
    each a list of {source, links}. classify_sources decides which named source is which - the
    same taxonomy scoring and the badges use - so the reference list never labels a PoC as a
    public exploit."""
    evidence: dict = {}
    for cve in cve_ids:
        cve_u = cve.upper()
        ci = intel.get(cve_u)
        enr = enrichment.get(cve_u)
        links = dict(getattr(ci, "exploit_links", {}) or {}) if ci else {}

        def _entries(sources: list[str]) -> list[dict]:
            return [{"source": s, "links": links.get(s, [])} for s in sources]

        classified = classify_sources(getattr(ci, "exploit_sources", []) if ci else [])
        poc = _entries(classified["poc"])
        # Weak NVD/CIRCL "Exploit" reference: a PoC-level signal with the reference URLs attached.
        if ci and getattr(ci, "nvd_poc", False):
            ref_links = links.get("nvd", []) or links.get("advisory", [])
            poc.append({"source": "nvd/circl reference", "links": ref_links})

        in_the_wild: list[dict] = []
        nvd_detail = [f"https://nvd.nist.gov/vuln/detail/{cve_u}"]
        if cve_u in kev_matched:
            in_the_wild.append({"source": "cisa_kev", "links": nvd_detail})
        if ci and getattr(ci, "in_vulncheck_kev", False):
            in_the_wild.append({"source": "vulncheck_kev", "links": []})
        if ci and getattr(ci, "active_exploitation", False):
            in_the_wild.append({"source": "greynoise", "links": []})

        evidence[cve_u] = {
            "cvss_v3": getattr(enr, "cvss_v3_score", None) if enr else None,
            "cwe_ids": list(getattr(enr, "cwe_ids", []) or []) if enr else [],
            "in_the_wild": in_the_wild,
            "weaponized": _entries(classified["weaponized"]),
            "poc": poc,
        }
    return evidence
