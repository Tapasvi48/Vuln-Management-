"""Sign-in: first-run setup, login, roles, user management and the OEM / MSP portal."""

import pytest

from app.models.vulnerability_group import VulnerabilityGroup

PW = "Str0ngPassw0rd"


@pytest.fixture()
def auth_on(monkeypatch):
    monkeypatch.setenv("AUTH_DISABLED", "")


def _login(client, email, password=PW):
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_setup_login_and_roles(client, db, auth_on):
    assert client.get("/api/auth/status").json()["setup_required"] is True
    assert client.post("/api/auth/setup", json={"name": "Admin", "email": "a@x.io", "password": "short"}).status_code == 400
    r = client.post("/api/auth/setup", json={"name": "Admin", "email": "A@x.io", "password": PW})
    assert r.status_code == 200 and r.json()["user"]["role"] == "admin"
    assert client.post("/api/auth/setup", json={"name": "B", "email": "b@x.io", "password": PW}).status_code == 409

    # The API is closed without a token now.
    assert client.get("/api/vulnerabilities").status_code == 401
    admin = _login(client, "a@x.io")
    assert client.get("/api/vulnerabilities", headers=admin).status_code == 200
    assert client.post("/api/auth/login", json={"email": "a@x.io", "password": "wrong"}).status_code == 401

    # Admin creates an analyst, a viewer and an OEM account.
    for email, role, org in (("an@x.io", "analyst", None), ("v@x.io", "viewer", None), ("e@ericsson.com", "oem", "Ericsson")):
        r = client.post("/api/users", headers=admin, json={"email": email, "name": email, "role": role, "organization": org, "password": PW})
        assert r.status_code == 201, r.text
    assert client.post("/api/users", headers=admin, json={"email": "m@msp.io", "name": "M", "role": "msp"}).status_code == 400

    analyst = _login(client, "an@x.io")
    assert client.get("/api/users", headers=analyst).status_code == 403
    viewer = _login(client, "v@x.io")
    assert client.get("/api/vulnerabilities", headers=viewer).status_code == 200
    assert client.post("/api/vulnerabilities/bulk", headers=viewer, json={"ids": []}).status_code == 403
    oem = _login(client, "e@ericsson.com")
    assert client.get("/api/vulnerabilities", headers=oem).status_code == 403
    assert client.get("/api/portal/tickets", headers=oem).json()["items"] == []


def test_portal_sees_and_updates_only_its_tickets(client, db, auth_on):
    client.post("/api/auth/setup", json={"name": "Admin", "email": "a@x.io", "password": PW})
    admin = _login(client, "a@x.io")
    client.post("/api/users", headers=admin, json={"email": "e@ericsson.com", "name": "Erik", "role": "oem", "organization": "Ericsson", "password": PW})
    groups = []
    for name in ("MME patch", "SGW patch"):
        g = VulnerabilityGroup(dedup_key=name, group_key=f"{name}::Core", node_type="MME", vulnerability_name=name,
                               lob="Core", max_severity="high", priority_bucket="high")
        db.add(g)
        groups.append(g)
    db.flush()
    mine = client.post("/api/tickets", headers=admin, json={"vulnerability_ids": [str(groups[0].id)], "assignee": "Ericsson", "title": "Fix MME"}).json()
    other = client.post("/api/tickets", headers=admin, json={"vulnerability_ids": [str(groups[1].id)], "assignee": "Nokia", "title": "Fix SGW"}).json()

    oem = _login(client, "e@ericsson.com")
    listed = client.get("/api/portal/tickets", headers=oem).json()
    assert [t["ref"] for t in listed["items"]] == [mine["ref"]]
    assert client.get(f"/api/portal/tickets/{other['id']}", headers=oem).status_code == 404
    detail = client.patch(f"/api/portal/tickets/{mine['id']}", headers=oem, json={"status": "waiting_vendor", "comment": "patch due Friday"}).json()
    assert detail["status"] == "waiting_vendor"
    assert any("Erik (Ericsson)" == e["actor"] for e in detail["events"])
    assert client.patch(f"/api/portal/tickets/{mine['id']}", headers=oem, json={"status": "verified"}).status_code == 400
    r = client.patch(f"/api/portal/vulnerabilities/{groups[0].id}", headers=oem, json={"solution_status": "solution_available"})
    assert r.status_code == 200
    assert client.patch(f"/api/portal/vulnerabilities/{groups[1].id}", headers=oem, json={"solution_status": "solution_available"}).status_code == 404
