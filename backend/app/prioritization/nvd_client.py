"""NVD 2.0 CVE enrichment: authoritative CVSS v3.1 and CWE weakness classes.

Different in shape from the exploit feeds, and the differences are the whole reason this is
its own module rather than another entry in exploit_intel:

  * It is per-CVE, not a bulk dataset. NVD has no "give me everything" download; you ask for
    one CVE (or a small page) at a time.
  * It is rate-limited hard. Without an API key NVD allows ~5 requests per rolling 30s; with
    a free key, ~50. We throttle to stay under the keyless limit and pass the key when set.
  * It is enrichment, not evidence. CWE does not say a vulnerability is being exploited, so it
    never touches the exploit-evidence tier. Its payoff is weakness clustering and a canonical
    CVSS to cross-check the scanner's number against. The one exception is the "Exploit" tag on
    NVD reference URLs: it only means "a PoC write-up is linked", so it feeds the weak nvd_poc
    tier (0.3) rather than the confirmed public_poc tier.

Everything is cached in cve_enrichment on a TTL and every call degrades gracefully: on a
failure or a throttle we log and return whatever is cached, so ingestion never blocks on NVD.
"""

import logging
import threading
import time
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy.orm import Session
from tenacity import retry, stop_after_attempt, wait_exponential

from app.models.threat_intel import CveEnrichment
from app.settings_store import get_float_setting, get_secret, get_setting

logger = logging.getLogger(__name__)

# Keyless NVD budget is ~5 requests / 30s. Stay comfortably under it: one request every 7s
# without a key. With a key the ceiling is ~50/30s, so 0.7s. A process-wide lock enforces the
# spacing across the scoring worker pool - the feed is per-CVE and the workers are parallel,
# so without this they would burst straight past the limit and get throttled to a crawl.
_KEYLESS_INTERVAL = 7.0
_KEYED_INTERVAL = 0.7
_rate_lock = threading.Lock()
_last_call = 0.0


def _throttle(has_key: bool) -> None:
    global _last_call
    interval = _KEYED_INTERVAL if has_key else _KEYLESS_INTERVAL
    with _rate_lock:
        wait = interval - (time.monotonic() - _last_call)
        if wait > 0:
            time.sleep(wait)
        _last_call = time.monotonic()


@retry(stop=stop_after_attempt(2), wait=wait_exponential(multiplier=1, min=2, max=10), reraise=True)
def _fetch_one(client: httpx.Client, api_base: str, cve_id: str) -> dict | None:
    resp = client.get(api_base, params={"cveId": cve_id})
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    payload = resp.json()
    vulns = payload.get("vulnerabilities") or []
    return vulns[0].get("cve") if vulns else None


def _parse(cve: dict) -> tuple[float | None, str | None, list[str], list[str]]:
    """(cvss_v3_score, cvss_v3_vector, cwe_ids, exploit_references) from an NVD 2.0 `cve` object."""
    score = vector = None
    metrics = cve.get("metrics", {})
    # Prefer 3.1, fall back to 3.0. Both live under differently-named keys in NVD 2.0.
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key) or []
        if entries:
            data = entries[0].get("cvssData", {})
            score = data.get("baseScore")
            vector = data.get("vectorString")
            break

    cwe_ids: list[str] = []
    for weakness in cve.get("weaknesses", []) or []:
        for desc in weakness.get("description", []) or []:
            value = desc.get("value", "")
            # NVD uses sentinels like "NVD-CWE-noinfo"/"NVD-CWE-Other" for "no CWE assigned".
            if value.startswith("CWE-") and value not in cwe_ids:
                cwe_ids.append(value)

    # References whose tags include "Exploit" point at a public PoC/exploit write-up. Kept as
    # URLs so the evidence can be linked from the UI; they feed the weak nvd_poc tier only.
    exploit_references: list[str] = []
    for ref in cve.get("references", []) or []:
        if "Exploit" in (ref.get("tags") or []):
            url = ref.get("url", "")
            if url and url not in exploit_references:
                exploit_references.append(url)
    return score, vector, cwe_ids, exploit_references


def get_cve_enrichment(
    db: Session,
    cve_ids: list[str],
    *,
    fetch_missing: bool = True,
    max_fetch: int | None = None,
    force: bool = False,
) -> dict[str, CveEnrichment]:
    """Return {cve_id: CveEnrichment} for the given CVEs, using and refreshing cve_enrichment.

    Two call sites, two modes, because of the rate limit:

      * The scoring hot path calls with fetch_missing=False - cache only, instant, never
        stalls a parallel run waiting on NVD. Uncached CVEs simply have no enrichment yet.
      * The pre-warm phase (before the worker pool starts) calls with fetch_missing=True and a
        max_fetch cap, so each run enriches a bounded batch of new CVEs at NVD's pace and the
        rest fill in over subsequent runs. A free NVD key makes this ~10x faster.
      * The sandbox (force=True) always hits the live NVD feed for every CVE and writes
        through - it is a live view, never a cached one.

    A fetch failure leaves any stale row in place rather than dropping the data. Rows for CVEs
    NVD has nothing on are still written (empty CWE) so they are not re-requested every run.
    """
    unique = sorted({c.strip().upper() for c in cve_ids if c and c.strip()})
    if not unique:
        return {}

    ttl = get_float_setting(db, "nvd_cache_ttl_hours") or 168.0
    cutoff = datetime.now(timezone.utc) - timedelta(hours=ttl)
    cached = {row.cve_id: row for row in db.query(CveEnrichment).filter(CveEnrichment.cve_id.in_(unique)).all()}

    if force:
        missing, result = list(unique), {}
    else:
        result = {cve: row for cve, row in cached.items() if row.fetched_at >= cutoff}
        missing = [cve for cve in unique if cve not in result]
    if not missing or not fetch_missing:
        # Cache-only mode still returns any stale rows we have - stale CWE is fine, it does
        # not change. Only freshness of CVSS would lag, and NVD CVSS rarely moves.
        for cve in missing:
            if cve in cached:
                result[cve] = cached[cve]
        return result

    if max_fetch is not None:
        missing = missing[:max_fetch]

    api_base = str(get_setting(db, "nvd_api_base"))
    api_key = get_secret(db, "nvd_api_key")
    headers = {"apiKey": api_key} if api_key else {}

    with httpx.Client(timeout=20.0, headers=headers) as client:
        for cve in missing:
            _throttle(bool(api_key))
            try:
                raw = _fetch_one(client, api_base, cve)
            except Exception:
                logger.exception("NVD enrichment fetch failed for %s", cve)
                if cve in cached:
                    result[cve] = cached[cve]  # keep the stale row rather than losing it
                continue
            score, vector, cwe_ids, exploit_references = _parse(raw) if raw else (None, None, [], [])
            row = cached.get(cve) or CveEnrichment(cve_id=cve)
            row.cvss_v3_score = score
            row.cvss_v3_vector = vector
            row.cwe_ids = cwe_ids
            row.exploit_references = exploit_references
            db.add(row)
            result[cve] = row
    db.commit()
    return result
