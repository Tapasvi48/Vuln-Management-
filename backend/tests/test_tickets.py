"""Ticket flow: raise from vulnerabilities, work it, resolve, verified when every linked
vulnerability is closed, reopened when a rescan finds one again."""

import pytest

from app.models.vulnerability_group import VulnerabilityGroup


@pytest.fixture()
def vulns(db):
    out = []
    for name, bucket in (("Vuln A", "critical"), ("Vuln B", "high")):
        g = VulnerabilityGroup(dedup_key=f"dk-{name}", group_key=f"dk-{name}::Core", node_type="MME",
                               vulnerability_name=name, lob="Core", max_severity="high", priority_bucket=bucket,
                               risk_score=80.0)
        db.add(g)
        out.append(g)
    db.flush()
    return out


def test_ticket_flow(client, db, vulns):
    ids = [str(g.id) for g in vulns]
    t = client.post("/api/tickets", json={"vulnerability_ids": ids, "title": "Patch MME", "assignee": "Core Ops"}).json()
    assert t["ref"] == "TKT-0001" and t["status"] == "open" and t["priority"] == "critical"
    assert t["due_date"] and t["vulnerabilities"] == 2 and t["lob"] == "Core"
    # The vulnerabilities pick up the assignee and the ticket link.
    db.expire_all()
    assert all(g.assignee == "Core Ops" for g in vulns)
    assert client.get(f"/api/tickets/for-vulnerability/{ids[0]}").json()[0]["ref"] == "TKT-0001"

    d = client.patch(f"/api/tickets/{t['id']}", json={"status": "in_progress", "comment": "change window Friday"}).json()
    assert d["status"] == "in_progress"
    db.expire_all()
    assert all(g.solution_status == "solution_available" for g in vulns)
    client.patch(f"/api/tickets/{t['id']}", json={"comment": "vendor patch received"})
    client.patch(f"/api/tickets/{t['id']}", json={"status": "resolved"})

    # Rescan closes both -> verified.
    for g in vulns:
        g.solution_status = "resolved"
    db.flush()
    listed = client.get("/api/tickets", params={"status": "verified"}).json()
    assert listed["total"] == 1 and listed["items"][0]["status"] == "verified"
    # Rescan finds one again -> back to in progress.
    vulns[1].solution_status = "no_remark"
    db.flush()
    again = client.get("/api/tickets").json()
    assert again["items"][0]["status"] == "in_progress" and again["counts"]["active"] == 1
    events = client.get(f"/api/tickets/{t['id']}").json()["events"]
    kinds = [e["kind"] for e in events]
    assert {"created", "status", "comment", "reopened"} <= set(kinds)


def test_bad_requests(client, vulns):
    assert client.post("/api/tickets", json={"vulnerability_ids": []}).status_code == 400
    t = client.post("/api/tickets", json={"vulnerability_ids": [str(vulns[0].id)]}).json()
    assert t["title"] == "Vuln A"  # defaults to the vulnerability name
    assert client.patch(f"/api/tickets/{t['id']}", json={"status": "nope"}).status_code == 400
