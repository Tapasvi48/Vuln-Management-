from app.remediation import scheduler as sch


class _FakeThread:
    started: list = []

    def __init__(self, *a, **k):
        pass

    def start(self):
        _FakeThread.started.append(1)


def _run(monkeypatch, channel: str) -> int:
    _FakeThread.started = []
    monkeypatch.setattr(sch.settings, "remediation_channel", channel)
    monkeypatch.setattr(sch.threading, "Thread", _FakeThread)
    sch.start_scheduler()
    sch.stop_scheduler()
    return len(_FakeThread.started)


def test_only_the_deadline_sweep_runs_when_not_email(monkeypatch):
    # Vendor follow-up and exception expiry do not depend on the ticket channel.
    assert _run(monkeypatch, "jira") == 1


def test_email_adds_the_two_ticket_loops(monkeypatch):
    assert _run(monkeypatch, "email") == 3
