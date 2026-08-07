#!/usr/bin/env python3
"""Host-side exploit-intel feed fetcher.

Downloads all threat-intel feeds into a single canonical JSON cache at
``data/intel/``.  The backend reads these files instead of hitting the network
at runtime.

Files produced
--------------
manifest.json       - {generated_at, sources}
kev_cves.json       - ["CVE-2021-44228", ...]
epss_scores.json    - {"CVE-...": {"score", "percentile", "model_version"}}
exploit_refs.json   - {"CVE-...": {"exploit_sources": [...], "exploit_links": {...},
                                    "in_vulncheck_kev": bool}}
nvd.json            - {"CVE-...": {"cvss_v3_score", "cvss_v3_vector", "cwe_ids": [...]}}

Environment variables
---------------------
NVD_API_KEY           - NVD 2.0 key (free, ~50 req / 30s)
VULNCHECK_API_KEY     - VulnCheck token for their KEV backup endpoint

Run::

    python scripts/fetch_intel_data.py                          # all sources
    python scripts/fetch_intel_data.py --dir /opt/intel          # custom output dir
    python scripts/fetch_intel_data.py --source cisa_kev         # one source only
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

logger = logging.getLogger("fetch_intel_data")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_OUTPUT_DIR = Path(__file__).resolve().parent.parent / "data" / "intel"
# NVD 2.0 rate limits: ~50 requests / 30s with a key, ~5 / 30s without. Space calls to stay
# comfortably under each ceiling so a keyless run still succeeds (just slower).
_KEYED_INTERVAL = 0.7
_KEYLESS_INTERVAL = 6.5


def _client() -> httpx.Client:
    return httpx.Client(timeout=httpx.Timeout(60.0, connect=15.0), follow_redirects=True)


def _save_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")


def _load_json(path: Path, default):
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return default


# -------------------------------------------------------------------------
# Sources
# -------------------------------------------------------------------------


def _fetch_cisa_kev() -> tuple[set[str], dict]:
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    with _client() as client:
        resp = client.get(url)
        resp.raise_for_status()
        payload = resp.json()
    cves = {
        vuln["cveID"].strip().upper()
        for vuln in payload.get("vulnerabilities", [])
        if vuln.get("cveID")
    }
    meta = {
        "source": "cisa_kev",
        "url": url,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "row_count": len(cves),
    }
    return cves, meta


def _fetch_epss() -> tuple[dict[str, dict], dict]:
    url = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
    with _client() as client:
        resp = client.get(url, follow_redirects=True)
        resp.raise_for_status()
        text = resp.text  # httpx auto-decodes gzip
    scores: dict[str, dict] = {}
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        cve = (row.get("cve") or "").strip().upper()
        if not cve or cve == "CVE":
            continue
        try:
            scores[cve] = {
                "score": float(row["epss"]),
                "percentile": float(row["percentile"]),
                "model_version": row.get("model_version", ""),
            }
        except (KeyError, ValueError):
            continue
    meta = {
        "source": "epss",
        "url": url,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "row_count": len(scores),
    }
    return scores, meta


def _fetch_exploitdb() -> tuple[dict[str, list[str]], dict]:
    url = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
    with _client() as client:
        resp = client.get(url)
        resp.raise_for_status()
        text = resp.text
    links: dict[str, list[str]] = {}
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        codes = row.get("codes") or ""
        exploit_id = (row.get("id") or "").strip()
        if not exploit_id:
            continue
        url_fmt = f"https://www.exploit-db.com/exploits/{exploit_id}"
        for match in _CVE_RE.finditer(codes):
            links.setdefault(match.group(0).upper(), []).append(url_fmt)
    meta = {
        "source": "exploitdb",
        "url": url,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "row_count": len(links),
    }
    return links, meta


def _fetch_metasploit() -> tuple[dict[str, list[str]], dict]:
    url = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
    with _client() as client:
        resp = client.get(url)
        resp.raise_for_status()
        payload = resp.json()
    links: dict[str, list[str]] = {}
    for module_id, entry in payload.items():
        cves = entry.get("references", {}).get("cve", [])
        if not cves:
            continue
        url_fmt = f"https://www.rapid7.com/db/modules/{module_id}"
        for cve in cves:
            cve_u = cve.strip().upper()
            if _CVE_RE.fullmatch(cve_u):
                links.setdefault(cve_u, []).append(url_fmt)
    meta = {
        "source": "metasploit",
        "url": url,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "row_count": len(links),
    }
    return links, meta


def _fetch_nuclei() -> tuple[dict[str, dict], dict]:
    url = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
    with _client() as client:
        resp = client.get(url)
        resp.raise_for_status()
        payload = resp.json()
    refs: dict[str, dict] = {}
    for cve, entry in payload.items():
        cve_u = cve.strip().upper()
        if not _CVE_RE.fullmatch(cve_u):
            continue
        entry = entry or {}
        refs[cve_u] = {
            "severity": entry.get("severity"),
            "description": entry.get("description"),
            "urls": entry.get("urls", []),
        }
    meta = {
        "source": "nuclei",
        "url": url,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "row_count": len(refs),
    }
    return refs, meta


def _fetch_vulncheck_kev(api_key: str) -> tuple[set[str], dict]:
    url = "https://api.vulncheck.com/v3/backup/vulncheck-kev"
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    with _client() as client:
        resp = client.get(url, headers=headers)
        resp.raise_for_status()
        payload = resp.json()
    entries = payload.get("data", {}).get("vulnerabilities", payload.get("vulnerabilities", []))
    cves = set()
    for entry in entries:
        cve_id = entry.get("cve_id") or entry.get("cveID") or entry.get("cve")
        if cve_id:
            cves.add(cve_id.strip().upper())
    meta = {
        "source": "vulncheck_kev",
        "url": url,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "row_count": len(cves),
    }
    return cves, meta


@retry(stop=stop_after_attempt(2), wait=wait_exponential(multiplier=1, min=1, max=8))
def _fetch_nvd_one(client: httpx.Client, base: str, cve: str) -> dict | None:
    headers = {"apiKey": os.environ.get("NVD_API_KEY", "")} if os.environ.get("NVD_API_KEY") else {}
    resp = client.get(base, params={"cveId": cve}, headers=headers)
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    payload = resp.json()
    vulns = payload.get("vulnerabilities") or []
    return vulns[0].get("cve") if vulns else None


def _parse_nvd(cve: dict) -> dict:
    score = vector = None
    metrics = cve.get("metrics", {})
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
            if value.startswith("CWE-") and value not in cwe_ids:
                cwe_ids.append(value)
    return {"cvss_v3_score": score, "cvss_v3_vector": vector, "cwe_ids": cwe_ids}


# -------------------------------------------------------------------------
# Cache builder
# -------------------------------------------------------------------------


def build_cache(
    *,
    output_dir: Path,
    sources: list[str],
    nvd_cves: set[str] | None = None,
    nvd_limit: int | None = None,
) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    manifest: dict = {"generated_at": datetime.now(timezone.utc).isoformat(), "sources": {}}
    all_cves: set[str] = set()
    epss_data = _load_json(output_dir / "epss_scores.json", {})
    exploitdb_links: dict[str, list[str]] = {}
    metasploit_links: dict[str, list[str]] = {}
    nuclei_refs: dict[str, dict] = {}
    vc_kev = set()

    def _run(name: str, fn):
        nonlocal all_cves, epss_data, exploitdb_links, metasploit_links, nuclei_refs, vc_kev
        if name not in sources:
            logger.info("Skipping %s (not in source list)", name)
            return
        logger.info("Fetching %s ...", name)
        try:
            data, meta = fn()
            manifest["sources"][name] = meta
            if name == "cisa_kev":
                all_cves.update(data)
            elif name == "epss":
                epss_data = data
            elif name == "exploitdb":
                exploitdb_links = data
            elif name == "metasploit":
                metasploit_links = data
            elif name == "nuclei":
                nuclei_refs = data
            elif name == "vulncheck_kev":
                vc_kev = data
            logger.info("  %s: %d rows", name, meta.get("row_count", len(data) if isinstance(data, dict) else 0))
        except Exception as exc:
            logger.exception("  %s FAILED: %s", name, exc)
            manifest["sources"][name] = {
                "source": name,
                "fetched_at": datetime.now(timezone.utc).isoformat(),
                "error": str(exc),
            }

    _run("cisa_kev", _fetch_cisa_kev)
    _run("epss", _fetch_epss)
    _run("exploitdb", _fetch_exploitdb)
    _run("metasploit", _fetch_metasploit)
    _run("nuclei", _fetch_nuclei)
    _run("vulncheck_kev", lambda: _fetch_vulncheck_kev(os.environ.get("VULNCHECK_API_KEY", "")))

    # Merge exploit refs
    merged_refs: dict[str, dict] = {}
    for cve, urls in exploitdb_links.items():
        merged_refs.setdefault(cve, {"exploit_sources": [], "exploit_links": {}})
        merged_refs[cve]["exploit_sources"].append("exploitdb")
        merged_refs[cve]["exploit_links"]["exploitdb"] = urls
    for cve, urls in metasploit_links.items():
        merged_refs.setdefault(cve, {"exploit_sources": [], "exploit_links": {}})
        merged_refs[cve]["exploit_sources"].append("metasploit")
        merged_refs[cve]["exploit_links"]["metasploit"] = urls
    for cve in vc_kev:
        merged_refs.setdefault(cve, {"exploit_sources": [], "exploit_links": {}})
        merged_refs[cve]["in_vulncheck_kev"] = True
    for cve in nuclei_refs:
        merged_refs.setdefault(cve, {"exploit_sources": [], "exploit_links": {}})
        if "nuclei" not in merged_refs[cve]["exploit_sources"]:
            merged_refs[cve]["exploit_sources"].append("nuclei")
    _save_json(output_dir / "exploit_refs.json", merged_refs)
    all_cves.update(merged_refs.keys())

    # KEV set
    cisa_kev = all_cves.copy()  # cisa_kev is the dominant KEV source for this set
    _save_json(output_dir / "kev_cves.json", sorted(cisa_kev))

    # EPSS filter to known CVEs (optional, keeps file smaller)
    if epss_data:
        known = all_cves
        epss_filtered = {c: v for c, v in epss_data.items() if c in known}
        _save_json(output_dir / "epss_scores.json", epss_filtered)
    else:
        _save_json(output_dir / "epss_scores.json", {})

    # NVD enrichment. Universe is every known CVE, or a targeted set (--nvd-cves-file) so a
    # keyless run can enrich just the CVEs actually present in the estate in a few minutes
    # rather than crawling the whole KEV/exploit universe for hours.
    if "nvd" in sources:
        nvd_path = output_dir / "nvd.json"
        existing_nvd = _load_json(nvd_path, {})
        nvd_api = os.environ.get("NVD_API_KEY")
        interval = _KEYED_INTERVAL if nvd_api else _KEYLESS_INTERVAL
        nvd_base = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        universe = nvd_cves if nvd_cves is not None else all_cves
        to_fetch = sorted(universe - set(existing_nvd.keys()))
        if nvd_limit is not None:
            to_fetch = to_fetch[:nvd_limit]
        logger.info(
            "NVD: %d already cached, %d to fetch (%s, ~%.1fs/CVE)",
            len(existing_nvd), len(to_fetch), "keyed" if nvd_api else "keyless", interval,
        )
        if to_fetch:
            last = 0.0
            with _client() as client:
                for i, cve in enumerate(to_fetch):
                    wait = interval - (time.monotonic() - last)
                    if wait > 0:
                        time.sleep(wait)
                    try:
                        raw = _fetch_nvd_one(client, nvd_base, cve)
                        existing_nvd[cve] = _parse_nvd(raw) if raw else {"cvss_v3_score": None, "cvss_v3_vector": None, "cwe_ids": []}
                    except Exception:
                        logger.exception("NVD fetch failed for %s", cve)
                    if (i + 1) % 50 == 0:
                        logger.info("  NVD: %d/%d fetched", i + 1, len(to_fetch))
                        _save_json(nvd_path, existing_nvd)
                    last = time.monotonic()
            _save_json(nvd_path, existing_nvd)
        manifest["sources"]["nvd"] = {
            "source": "nvd",
            "fetched_at": datetime.now(timezone.utc).isoformat(),
            "row_count": len(existing_nvd),
            "keyed": bool(nvd_api),
        }

    _save_json(output_dir / "manifest.json", manifest)
    return manifest


# -------------------------------------------------------------------------
# CLI
# -------------------------------------------------------------------------


_SOURCES = ["cisa_kev", "epss", "exploitdb", "metasploit", "nuclei", "vulncheck_kev", "nvd"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fetch exploit-intel feeds into a local JSON cache")
    ap.add_argument(
        "--dir",
        type=Path,
        default=_OUTPUT_DIR,
        help=f"Output directory (default: {_OUTPUT_DIR})",
    )
    ap.add_argument("--source", action="append", choices=_SOURCES, help="Fetch only this source (repeatable)")
    ap.add_argument("--all", action="store_true", help="Fetch all sources (default)")
    ap.add_argument(
        "--nvd-cves-file",
        type=Path,
        help="Restrict NVD enrichment to the CVEs listed in this file (one per line). Lets a "
        "keyless run enrich just the estate's CVEs in minutes instead of the whole universe.",
    )
    ap.add_argument("--nvd-limit", type=int, help="Cap how many CVEs the NVD step fetches this run.")
    args = ap.parse_args(argv)

    sources = args.source if args.source else list(_SOURCES)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)

    nvd_cves: set[str] | None = None
    if args.nvd_cves_file:
        nvd_cves = {
            m.group(0).upper()
            for line in args.nvd_cves_file.read_text(encoding="utf-8").splitlines()
            if (m := _CVE_RE.search(line))
        }
        logger.info("NVD restricted to %d CVE(s) from %s", len(nvd_cves), args.nvd_cves_file)

    build_cache(output_dir=args.dir, sources=sources, nvd_cves=nvd_cves, nvd_limit=args.nvd_limit)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
