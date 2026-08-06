"""Enrich a CVE set with the same feeds the main pipeline uses (NVD CVSS/CWE, EPSS, KEV,
exploit intel), aggregated the way score_dedup_key aggregates across a dedup_key's CVEs: max
CVSS, max EPSS, union of CWE/exploit sources/links, any-KEV, any-active-exploitation."""

from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from app.models.threat_intel import KevEntry
from app.prioritization.epss_client import get_epss_scores
from app.prioritization.exploit_intel import get_exploit_intel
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


def _is_kev(db: Session, cve_ids: list[str]) -> bool:
    upper = [c.upper() for c in cve_ids]
    return db.query(KevEntry).filter(KevEntry.cve_id.in_(upper)).count() > 0


def enrich_cves(db: Session, cve_ids: list[str]) -> EnrichResult:
    result = EnrichResult()
    if not cve_ids:
        return result
    enrichment = get_cve_enrichment(db, cve_ids, fetch_missing=True, max_fetch=len(cve_ids))
    epss = get_epss_scores(db, cve_ids)
    intel = get_exploit_intel(db, cve_ids)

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

    if cve_ids:
        result.exploit_links.setdefault("nvd", [f"https://nvd.nist.gov/vuln/detail/{c}" for c in cve_ids])
    result.is_kev = _is_kev(db, cve_ids)
    return result
