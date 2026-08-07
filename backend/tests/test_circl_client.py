import httpx

from app.prioritization import circl_client as cc
from app.prioritization.circl_client import _fetch_one, references_hint_poc


def _client_for(payload: dict, status: int = 200):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json=payload if status == 200 else None)

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_parses_cve_json_5_references():
    payload = {
        "containers": {
            "cna": {
                "references": [
                    {"url": "https://github.com/foo/poc"},
                    {"url": "https://example.com/advisory"},
                ]
            },
            "adp": {"references": [{"url": "https://github.com/foo/poc"}]},  # dup dropped
        },
        "refmap": {},  # legacy shape empty in 5.0
    }
    with _client_for(payload) as client:
        urls = _fetch_one(client, "https://cve.circl.lu/api/cve", "CVE-2021-1")
    assert urls == ["https://github.com/foo/poc", "https://example.com/advisory"]


def test_parses_legacy_refmap():
    payload = {
        "refmap": {
            "MISC": [
                {"ref": "https://snyk.io/vuln/SNYK-1", "type": "MISC"},
                {"ref": "https://github.com/foo/poc", "type": "MISC"},
            ]
        }
    }
    with _client_for(payload) as client:
        urls = _fetch_one(client, "https://cve.circl.lu/api/cve", "CVE-2021-1")
    assert urls == ["https://snyk.io/vuln/SNYK-1", "https://github.com/foo/poc"]


def test_miss_returns_empty():
    with _client_for({}, status=404) as client:
        assert _fetch_one(client, "https://cve.circl.lu/api/cve", "CVE-2021-1") == []


def test_references_hint_poc_hosts():
    assert references_hint_poc(["https://example.com/advisory"]) is False
    assert references_hint_poc(["https://github.com/foo/poc"]) is True
    assert references_hint_poc(["https://security-advisories.github.com/GHSA-1"]) is True
    assert references_hint_poc(["https://go.dev/issue/123", "https://snyk.io/x"]) is True
