import uuid
from datetime import datetime, timedelta, timezone

from app.models.contact import Contact
from app.models.remediation import RemediationTicket
from app.models.vulnerability_group import VulnerabilityGroup


def test_aging_buckets_overdue(client, db):
    v = VulnerabilityGroup(dedup_key="k", group_key=f"k::{uuid.uuid4()}", node_type="perimeter",
                           vulnerability_name="CVE-1", lob="Payments", max_severity="critical",
                           priority_bucket="critical")
    db.add(v)
    c = Contact(name="Al", email="al@vendor.com")
    db.add(c)
    db.flush()
    db.add(RemediationTicket(vulnerability_group_id=v.id, contact_id=c.id, current_status_key="acknowledged",
                             first_sent_at=datetime.now(timezone.utc) - timedelta(days=10)))
    db.commit()
    body = client.get("/api/dashboard/aging").json()
    assert body["buckets"]["overdue"] == 1
    assert body["tickets"][0]["overdue"] is True and body["tickets"][0]["vulnerability_name"] == "CVE-1"
