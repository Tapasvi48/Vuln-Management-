from app.remediation import scheduler as sch


def test_noop_when_not_email(monkeypatch):
    monkeypatch.setattr(sch.settings, "remediation_channel", "jira")
    started = []
    monkeypatch.setattr(sch.threading, "Thread", lambda *a, **k: started.append(1))
    sch.start_scheduler()
    assert started == []


def test_launches_two_for_email(monkeypatch):
    monkeypatch.setattr(sch.settings, "remediation_channel", "email")
    started = []

    class FakeThread:
        def __init__(self, *a, **k):
            pass
        def start(self):
            started.append(1)

    monkeypatch.setattr(sch.threading, "Thread", FakeThread)
    sch.start_scheduler()
    assert len(started) == 2
    sch.stop_scheduler()
