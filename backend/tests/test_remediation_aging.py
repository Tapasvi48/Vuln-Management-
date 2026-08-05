import uuid
from datetime import datetime, timedelta, timezone

from app.models.remediation import RemediationTicket
from app.models.vulnerability_group import VulnerabilityGroup
from app.remediation.aging import is_overdue, ticket_age_days


def _v(bucket):
    return VulnerabilityGroup(dedup_key="k", group_key=f"k::{uuid.uuid4()}", node_type="perimeter",
                              vulnerability_name="X", lob="L", max_severity="high", priority_bucket=bucket)


def _t(**kw):
    return RemediationTicket(vulnerability_group_id=uuid.uuid4(), contact_id=uuid.uuid4(), **kw)


def test_age_none_when_never_sent():
    assert ticket_age_days(_t(), datetime.now(timezone.utc)) is None


def test_critical_overdue_after_three_days():
    now = datetime.now(timezone.utc)
    assert is_overdue(_t(current_status_key="acknowledged", first_sent_at=now - timedelta(days=4)), _v("critical"), now)


def test_within_threshold_ok():
    now = datetime.now(timezone.utc)
    assert not is_overdue(_t(current_status_key="acknowledged", first_sent_at=now - timedelta(days=1)), _v("critical"), now)


def test_resolved_never_overdue():
    now = datetime.now(timezone.utc)
    assert not is_overdue(_t(current_status_key="resolved", first_sent_at=now - timedelta(days=99)), _v("critical"), now)


def test_status_update_resets():
    now = datetime.now(timezone.utc)
    assert not is_overdue(_t(current_status_key="in_progress", first_sent_at=now - timedelta(days=10), last_status_at=now - timedelta(days=1)), _v("critical"), now)
