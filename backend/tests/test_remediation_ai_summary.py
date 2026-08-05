from app.remediation import ai_summary as ai


def test_summary(monkeypatch):
    monkeypatch.setattr(ai, "chat_json", lambda *a, **k: {"summary": "Patch scheduled next window."})
    assert ai.summarize_reply("we patch next week") == "Patch scheduled next window."


def test_empty():
    assert ai.summarize_reply("  ") is None


def test_failure(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("down")
    monkeypatch.setattr(ai, "chat_json", boom)
    assert ai.summarize_reply("text") is None
