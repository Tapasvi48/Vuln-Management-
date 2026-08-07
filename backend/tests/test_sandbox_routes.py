import io
import uuid

from app.sandbox import assess as az


_CSV = ("IP Address,Node/Host Name,Node Type,Vulnerability  Name,Severity,Risk,Closure Action Plan,Timeline\n"
        "10.0.0.1,db01,database,CVE-2024-1234,High,Medium,Patch,2026-09-01\n")


def test_upload_creates_batch(client):
    resp = client.post("/api/sandbox/upload",
                       files={"file": ("t.csv", io.BytesIO(_CSV.encode()), "text/csv")})
    assert resp.status_code == 201
    body = resp.json()
    assert body["total"] == 1 and body["status"] == "enriching"


def test_upload_bad_csv_400(client):
    bad = io.BytesIO(b"IP Address,Severity\n1.2.3.4,High\n")
    resp = client.post("/api/sandbox/upload", files={"file": ("t.csv", bad, "text/csv")})
    assert resp.status_code == 400


def test_upload_long_strings_truncated_not_500(client):
    # Reporter free-text routinely exceeds the VARCHAR column width; the route must truncate
    # to the model length so the insert succeeds instead of raising a 500 (which surfaces to
    # the browser as a CORS block because the error response carries no CORS header).
    long_risk = "x" * 200
    csv_text = (
        "IP Address,Node Type,Vulnerability Name,Risk\n"
        f"2401:4900:24:252c::8,server,CVE-2024-1,{long_risk}\n"
    )
    resp = client.post(
        "/api/sandbox/upload",
        files={"file": ("t.csv", io.BytesIO(csv_text.encode()), "text/csv")},
    )
    assert resp.status_code == 201
    rows = client.get(f"/api/sandbox/{resp.json()['id']}/results").json()
    assert len(rows) == 1
    # reporter_risk is String(64) - truncated. ip_address fits, kept verbatim.
    assert rows[0]["reporter_risk"] == "x" * 64
    assert rows[0]["ip_address"] == "2401:4900:24:252c::8"


def test_results_sorted(client, db, monkeypatch):
    monkeypatch.setattr(az, "resolve_cves", lambda db, name: (["CVE-2024-1"], "cve_in_name"))
    monkeypatch.setattr(az, "enrich_cves", lambda db, c, **k: az.EnrichResult())

    class _Ai:
        rationale = "r"; exploitation_assessment = "unknown"; risk_score = 10
        exploitability_score = 55
        def __init__(self, bucket): self.bucket = bucket
    buckets = iter(["low", "critical"])
    monkeypatch.setattr(az, "score_with_ollama", lambda **k: _Ai(next(buckets)))

    up = client.post("/api/sandbox/upload", files={"file": ("t.csv", io.BytesIO(
        ("IP Address,Node/Host Name,Node Type,Vulnerability  Name\n"
         "1,a,web,CVE-2024-1\n2,b,web,CVE-2024-2\n").encode()), "text/csv")})
    batch_id = up.json()["id"]
    az.assess_batch(db, uuid.UUID(batch_id))
    db.commit()
    rows = client.get(f"/api/sandbox/{batch_id}/results").json()
    assert rows[0]["priority_bucket"] == "critical" and rows[1]["priority_bucket"] == "low"


def test_prioritize_route_guard(client, db):
    up = client.post("/api/sandbox/upload", files={"file": ("t.csv", io.BytesIO(
        ("IP Address,Node Type,Vulnerability  Name\n"
         "1,server,CVE-2024-9\n").encode()), "text/csv")})
    batch_id = up.json()["id"]

    # While enrichment is in flight (status "enriching") prioritization is rejected.
    assert client.post(f"/api/sandbox/{batch_id}/prioritize").status_code == 409

    db.execute(__import__("sqlalchemy").text("UPDATE sandbox_batch SET status = 'ready'"))
    db.commit()
    resp = client.post(f"/api/sandbox/{batch_id}/prioritize")
    assert resp.status_code == 202 and resp.json()["status"] == "started"


def test_prioritize_unknown_batch_404(client):
    assert client.post(f"/api/sandbox/{__import__('uuid').uuid4()}/prioritize").status_code == 404

