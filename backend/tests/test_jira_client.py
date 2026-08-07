"""Unit tests for the Jira REST client. Live traffic is mocked at httpx.request so the
tests exercise URL building, auth headers and request payloads without a Jira instance."""

import base64

import httpx
import pytest

from app.remediation.jira_client import JiraClient, JiraError, _plain_to_adf


class _Resp:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}

    def json(self):
        return self._payload


def make_client():
    return JiraClient("https://acme.atlassian.net/", "bot@corp.com", "tok-123", "VULN", "Task")


def test_server_url_normalised_and_auth_header(monkeypatch):
    calls = []

    def fake_request(method, url, **kwargs):
        calls.append((method, url, kwargs))
        return _Resp(200, {"displayName": "Bot"})

    monkeypatch.setattr("app.remediation.jira_client.httpx.request", fake_request)
    client = make_client()
    assert client.test_connection() == "Bot"
    method, url, kwargs = calls[0]
    headers = kwargs["headers"]
    assert url == "https://acme.atlassian.net/rest/api/3/myself"
    expected = base64.b64encode(b"bot@corp.com:tok-123").decode()
    assert headers["Authorization"] == f"Basic {expected}"


def test_create_issue_payload(monkeypatch):
    calls = []

    def fake_request(method, url, **kwargs):
        calls.append((method, url, kwargs))
        if "/createmeta" in url:
            return _Resp(200, {"projects": [{"issuetypes": [
                {"id": "10001", "name": "Task"}, {"id": "10002", "name": "Bug"}]}]})
        return _Resp(201, {"key": "VULN-7"})

    monkeypatch.setattr("app.remediation.jira_client.httpx.request", fake_request)
    client = make_client()
    key, url = client.create_issue(summary="[critical] CVE-1", description="line1\nline2",
                                   priority_name="Highest", labels=["Payments"])
    assert (key, url) == ("VULN-7", "https://acme.atlassian.net/browse/VULN-7")
    create = [c for c in calls if c[1].endswith("/issue") and c[0] == "POST"][0]
    body = create[2]["json"]["fields"]
    assert body["project"] == {"key": "VULN"}
    assert body["issuetype"] == {"id": "10001"}
    assert body["priority"] == {"name": "Highest"}
    assert body["labels"] == ["Payments"]
    assert body["description"]["content"][0]["content"][0]["text"] == "line1"


def test_create_issue_requires_project(monkeypatch):
    calls = []
    monkeypatch.setattr("app.remediation.jira_client.httpx.request",
                        lambda *a, **k: calls.append(1) or _Resp(200, {}))
    client = JiraClient("https://acme.atlassian.net", "bot@corp.com", "tok-123", "", "Task")
    with pytest.raises(JiraError, match="project key"):
        client.create_issue(summary="s", description="d", priority_name="High")


def test_get_issue_status(monkeypatch):
    monkeypatch.setattr(
        "app.remediation.jira_client.httpx.request",
        lambda method, url, **kw: _Resp(200, {"fields": {"status": {"name": "In Progress"}}}),
    )
    client = make_client()
    assert client.get_issue("VULN-1")["fields"]["status"]["name"] == "In Progress"


def test_transition_fires(monkeypatch):
    calls = []

    def fake_request(method, url, **kwargs):
        calls.append((method, url, kwargs))
        if url.endswith("/transitions") and method == "GET":
            return _Resp(200, {"transitions": [
                {"id": "31", "name": "Resolve Issue", "to": {"name": "Done"}}]})
        return _Resp(204, {})

    monkeypatch.setattr("app.remediation.jira_client.httpx.request", fake_request)
    client = make_client()
    transitions = client.list_transitions("VULN-1")
    assert transitions[0]["to"]["name"] == "Done"
    client.transition("VULN-1", transitions[0]["id"])
    post = [c for c in calls if c[1].endswith("/transitions") and c[0] == "POST"][0]
    assert post[2]["json"] == {"transition": {"id": "31"}}


def test_error_is_jiraerror(monkeypatch):
    monkeypatch.setattr(
        "app.remediation.jira_client.httpx.request",
        lambda method, url, **kw: _Resp(403, {"errorMessages": ["Invalid API token"]}),
    )
    client = make_client()
    with pytest.raises(JiraError, match="Invalid API token"):
        client.test_connection()


def test_network_error_is_jiraerror(monkeypatch):
    def fake_request(method, url, **kwargs):
        raise httpx.ConnectError("boom", request=None)

    monkeypatch.setattr("app.remediation.jira_client.httpx.request", fake_request)
    client = make_client()
    with pytest.raises(JiraError, match="Could not reach Jira"):
        client.test_connection()


def test_plain_to_adf_keeps_lines():
    doc = _plain_to_adf("A\n\nB")
    assert doc["type"] == "doc" and doc["version"] == 1
    texts = [n["text"] for p in doc["content"] for n in p.get("content", []) if n.get("type") == "text"]
    assert texts == ["A", "B"]
