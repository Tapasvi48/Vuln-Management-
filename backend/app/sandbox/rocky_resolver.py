"""Resolve a 'Vulnerability Name' to CVEs so the normal enrichment can run. CVE ids present in
the name win outright; otherwise a Rocky advisory (RLSA-YYYY:NNNN) is expanded to its CVE
aliases via OSV.dev, memoized in rlsa_cve_cache. OSV/network failure is a miss, never fatal -
the row falls back to AI-only scoring upstream."""

import logging
import re
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.models.sandbox import RlsaCveCache

logger = logging.getLogger(__name__)

_CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)
_RLSA_RE = re.compile(r"RLSA-\d{4}:\d+", re.IGNORECASE)
_CACHE_TTL = timedelta(days=30)


def extract_cves_from_name(name: str) -> list[str]:
    seen: list[str] = []
    for match in _CVE_RE.findall(name or ""):
        cve = match.upper()
        if cve not in seen:
            seen.append(cve)
    return seen


def normalize_advisory_id(advisory: str) -> str:
    return advisory.strip().upper()


def _osv_lookup(advisory_id: str) -> list[str]:
    """CVEs for an advisory from OSV.dev. Raises on network/HTTP error.

    Distro advisories (Rocky/RLSA) don't put their CVEs in `aliases` - they land in `upstream`
    (and sometimes `related`). E.g. RLSA-2025:8686 has aliases=null but upstream=['CVE-2025-4802'].
    So gather CVE ids from all three fields, dedupe, keep order."""
    resp = httpx.get(f"{settings.osv_api_base}/{advisory_id}", timeout=20)
    resp.raise_for_status()
    body = resp.json()
    out: list[str] = []
    for field in ("aliases", "upstream", "related"):
        for value in body.get(field) or []:
            if isinstance(value, str) and value.upper().startswith("CVE-"):
                cve = value.upper()
                if cve not in out:
                    out.append(cve)
    return out


def _resolve_advisory(db: Session, advisory_id: str) -> list[str]:
    advisory_id = normalize_advisory_id(advisory_id)
    cached = db.get(RlsaCveCache, advisory_id)
    if cached is not None and cached.fetched_at >= datetime.now(timezone.utc) - _CACHE_TTL:
        return list(cached.cve_ids)
    try:
        cves = _osv_lookup(advisory_id)
    except Exception as exc:  # noqa: BLE001 - a lookup failure is a miss, not fatal
        logger.warning("OSV lookup failed for %s: %s", advisory_id, exc)
        return []
    if cached is None:
        db.add(RlsaCveCache(advisory_id=advisory_id, cve_ids=cves))
    else:
        cached.cve_ids = cves
        cached.fetched_at = datetime.now(timezone.utc)
    db.flush()
    return cves


def resolve_cves(db: Session, vulnerability_name: str) -> tuple[list[str], str]:
    direct = extract_cves_from_name(vulnerability_name)
    if direct:
        return direct, "cve_in_name"
    resolved: list[str] = []
    for advisory in _RLSA_RE.findall(vulnerability_name or ""):
        for cve in _resolve_advisory(db, advisory):
            if cve not in resolved:
                resolved.append(cve)
    if resolved:
        return resolved, "osv"
    return [], "unresolved"
