"""Fail fast on public sites this network cannot reach.

The public intel layers (GitHub PoC, trickest, CIRCL, NVD, EPSS, CISA KEV, ExploitDB, ...)
make one request per CVE. On a network that blocks those sites every request waits for its
full timeout, so scoring a few thousand CVEs could take hours and the scan looked stuck.

After a few consecutive connection failures to a public host it is marked down for a while
and further requests to it fail at once; scoring carries on with whatever is cached. Hosts
the admin configured (CrowdStrike, Tenable.sc, ServiceNow) are never short-circuited.
The per-host state is also what the UI shows as "public sources reachable or not".
"""

import logging
import threading
import time
from datetime import datetime, timezone

import httpx

logger = logging.getLogger(__name__)

_PUBLIC_SUFFIXES = (
    "github.com", "githubusercontent.com", "gitlab.com", "cisa.gov", "first.org",
    "nist.gov", "circl.lu", "sploitus.com", "attackerkb.com", "greynoise.io",
    "vulncheck.com", "projectdiscovery.io", "trickest.com", "exploit-db.com",
)
FAILURES_TO_TRIP = 3
DOWN_SECONDS = 15 * 60

_lock = threading.Lock()
_state: dict[str, dict] = {}


def _public(host: str) -> bool:
    host = (host or "").lower()
    return any(host == s or host.endswith("." + s) for s in _PUBLIC_SUFFIXES)


def status() -> list[dict]:
    """Per public host: ok / down, last success, last error."""
    now = time.time()
    with _lock:
        return [
            {"host": host, "reachable": not (s.get("down_until", 0) > now) and s.get("fails", 0) < FAILURES_TO_TRIP,
             "last_ok": s.get("last_ok"), "last_error": s.get("last_error"), "last_error_at": s.get("last_error_at")}
            for host, s in sorted(_state.items())
        ]


def _ok(host: str) -> None:
    with _lock:
        s = _state.setdefault(host, {})
        s.update(fails=0, down_until=0, last_ok=datetime.now(timezone.utc).isoformat())


def _failed(host: str, exc: Exception) -> None:
    with _lock:
        s = _state.setdefault(host, {})
        s["fails"] = s.get("fails", 0) + 1
        s["last_error"] = type(exc).__name__
        s["last_error_at"] = datetime.now(timezone.utc).isoformat()
        if s["fails"] >= FAILURES_TO_TRIP and not s.get("down_until", 0) > time.time():
            s["down_until"] = time.time() + DOWN_SECONDS
            logger.warning("Public source %s unreachable (%s); skipping it for %d min",
                           host, s["last_error"], DOWN_SECONDS // 60)


_original = httpx.HTTPTransport.handle_request
_installed = False


def _guarded(self, request: httpx.Request) -> httpx.Response:
    host = request.url.host
    if not _public(host):
        return _original(self, request)
    with _lock:
        down = _state.get(host, {}).get("down_until", 0) > time.time()
    if down:
        raise httpx.ConnectError(f"{host} skipped: unreachable from this network", request=request)
    try:
        response = _original(self, request)
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout, httpx.ProxyError) as exc:
        _failed(host, exc)
        raise
    _ok(host)
    return response


def install() -> None:
    """Idempotent; called once at app start."""
    global _installed
    if not _installed:
        httpx.HTTPTransport.handle_request = _guarded
        _installed = True
