"""Minimal Jira REST API v3 client for the Jira remediation channel.

Authentication is the Atlassian API-token flow: the account email plus a token generated at
https://id.atlassian.com/manage-profile/security/api-tokens, sent as HTTP Basic. Only the
endpoints this platform needs are wrapped (myself, create-meta, issue CRUD, transitions and
search); everything else stays in plain httpx calls made by the sync layer.

Every call funnels through _request() so the base URL, auth header, timeout and error
text live in one place. JiraError's message never contains the token (the caller in
routes/jira_settings.py scrubs it again as a last line of defence).
"""

import base64
import logging

import httpx

from app.config import settings

logger = logging.getLogger(__name__)

_TIMEOUT = 30.0
_API_BASE = "/rest/api/3"


class JiraError(Exception):
    """Raised for non-2xx responses and network failures. str(exc) is safe to show."""


def _safe_detail(resp: httpx.Response) -> str:
    """Best-effort human text from a Jira error body, truncated."""
    try:
        payload = resp.json()
        text = payload.get("errorMessages") or []
        errors = payload.get("errors") or {}
        parts = [*text, *[f"{k}: {v}" for k, v in errors.items()]]
        return ("; ".join(parts) if parts else f"HTTP {resp.status_code}").strip()[:500]
    except Exception:
        return f"HTTP {resp.status_code}"

class JiraClient:
    def __init__(self, server: str, email: str, api_token: str,
                 project_key: str = "", issue_type: str = "Task") -> None:
        self.server = (server or "").rstrip("/")
        self.email = email
        self.project_key = project_key
        self.issue_type = issue_type or "Task"
        self._headers = {
            "Authorization": "Basic " + base64.b64encode(f"{email}:{api_token}".encode()).decode(),
            "Accept": "application/json",
        }

    # -- plumbing ------------------------------------------------------------

    def _url(self, path: str) -> str:
        return f"{self.server}{_API_BASE}{path}"

    def _request(self, method: str, path: str, **kwargs) -> dict | list:
        url = self._url(path)
        try:
            resp = httpx.request(method, url, headers=self._headers, timeout=_TIMEOUT, **kwargs)
        except httpx.HTTPError as exc:
            raise JiraError(f"Could not reach Jira at {self.server}: {exc}") from exc
        if resp.status_code >= 400:
            raise JiraError(f"Jira {method} {path} failed: {_safe_detail(resp)}")
        if resp.status_code in (200, 201):
            return resp.json()
        return {}

    def issue_url(self, key: str) -> str:
        return f"{self.server}/browse/{key}"

    # -- connection / metadata ------------------------------------------------

    def test_connection(self) -> str:
        """Returns the authenticated user's display name, proving server + credentials work."""
        me = self._request("GET", "/myself")
        return str(me.get("displayName") or me.get("name") or "authenticated")

    def _issue_type_id(self) -> str | None:
        """Resolve the configured issue-type name to the project's type id (create-meta)."""
        if not self.project_key:
            return None
        meta = self._request(
            "GET",
            f"/issue/createmeta?projectKeys={self.project_key}&expand=projects.issuetypes.fields",
        )
        for project in meta.get("projects", []):
            for itype in project.get("issuetypes", []):
                if itype.get("name", "").lower() == self.issue_type.lower():
                    return str(itype["id"])
        for project in meta.get("projects", []):
            types = project.get("issuetypes", [])
            if types:
                return str(types[0]["id"])
        return None

    # -- issues ----------------------------------------------------------------

    def create_issue(self, *, summary: str, description: str, priority_name: str,
                     labels: list[str] | None = None) -> tuple[str, str]:
        """Create an issue in the configured project. Returns (key, browse_url)."""
        if not self.project_key:
            raise JiraError("Jira project key is not configured")
        issue_type_id = self._issue_type_id()
        fields: dict = {
            "project": {"key": self.project_key},
            "summary": summary,
            "description": _plain_to_adf(description),
            "issuetype": {"id": issue_type_id} if issue_type_id else {"name": self.issue_type},
        }
        if priority_name:
            fields["priority"] = {"name": priority_name}
        if labels:
            fields["labels"] = labels
        created = self._request("POST", "/issue", json={"fields": fields})
        key = str(created.get("key") or "")
        if not key:
            raise JiraError("Jira created an issue but returned no key")
        return key, self.issue_url(key)


    def get_issue(self, key: str) -> dict:
        """Fetch an issue's summary/status/priority/labels/created fields."""
        return self._request(
            "GET",
            f"/issue/{key}?fields=summary,status,priority,labels,created,updated",
        )

    def list_transitions(self, key: str) -> list[dict]:
        """Available transitions for an issue: [{id, name, to: {name, ...}}, ...]."""
        payload = self._request("GET", f"/issue/{key}/transitions")
        return payload.get("transitions", []) if isinstance(payload, dict) else []

    def transition(self, key: str, transition_id: str) -> None:
        self._request("POST", f"/issue/{key}/transitions",
                      json={"transition": {"id": str(transition_id)}})

    def search(self, jql: str, *, max_results: int = 200) -> list[dict]:
        """Search issues by JQL, returning each issue's key + summary + status."""
        payload = self._request(
            "GET", "/search",
            params={"jql": jql, "maxResults": max_results, "fields": "summary,status"},
        )
        return payload.get("issues", []) if isinstance(payload, dict) else []


def _plain_to_adf(text: str) -> dict:
    """Wrap plain text as an Atlassian Document Format document (one paragraph per line)."""
    lines = [ln for ln in (text or "").splitlines()]
    return {
        "type": "doc",
        "version": 1,
        "content": [{
            "type": "paragraph",
            "content": [{"type": "text", "text": ln}] if ln else [{"type": "hardBreak"}],
        } for ln in lines] or [{"type": "paragraph", "content": []}],
    }


def get_jira_client() -> JiraClient:
    """Client from the env-driven config. Runtime DB settings are resolved by
    jira_sync.get_jira_client(db); this is the fallback for startup paths."""
    return JiraClient(
        server=settings.jira_server,
        email=settings.jira_email,
        api_token=settings.jira_api_token,
        project_key=settings.jira_project_key,
        issue_type=settings.jira_issue_type,
    )
