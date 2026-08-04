"""The scoring-trace collector and the AI-call capture that feed the Prioritization Scoring
Trace page. These are pure/unit-level: they need neither the database nor a live Ollama, so
they exercise the instrumentation itself rather than a full score_dedup_key run (which is
covered by the existing pipeline behaviour and by the trace endpoint end-to-end)."""

import json

import app.prioritization.ollama_scorer as ollama_scorer
from app.prioritization.trace import AI, FEED, NULL_TRACE, ScoreTrace


def test_score_trace_records_steps_with_params_result_and_timing():
    trace = ScoreTrace()
    with trace.step("EPSS feed", FEED, {"cves": ["CVE-2021-1"]}) as s:
        s.update(scores_found=1, max_epss=0.42)

    assert len(trace.steps) == 1
    step = trace.steps[0]
    assert step.name == "EPSS feed"
    assert step.category == FEED
    assert step.params == {"cves": ["CVE-2021-1"]}
    assert step.result == {"scores_found": 1, "max_epss": 0.42}
    assert step.elapsed_ms >= 0

    as_dict = trace.as_dicts()[0]
    assert set(as_dict) == {"name", "category", "params", "result", "elapsed_ms"}
    assert trace.total_elapsed_ms() == round(step.elapsed_ms, 1)


def test_step_records_even_when_the_body_raises():
    trace = ScoreTrace()
    try:
        with trace.step("boom", FEED, {}) as s:
            s.update(started=True)
            raise ValueError("kaboom")
    except ValueError:
        pass
    # The finally in .step must still have recorded the (partial) step.
    assert len(trace.steps) == 1
    assert trace.steps[0].result == {"started": True}


def test_null_trace_records_nothing_and_is_inert():
    with NULL_TRACE.step("EPSS feed", FEED, {"cves": ["CVE-2021-1"]}) as s:
        s.update(scores_found=99)  # writes go to a throwaway dict
    assert NULL_TRACE.steps == []
    assert NULL_TRACE.total_elapsed_ms() == 0


class _FakeResponse:
    def __init__(self, content: str):
        self._content = content

    def raise_for_status(self):
        return None

    def json(self):
        return {"message": {"content": self._content}}


def test_score_with_ollama_emits_prompt_and_response_to_on_trace(monkeypatch):
    payload = {
        "priority_bucket": "high",
        "risk_score": 72,
        "exploitation_assessment": "poc_or_exploit_likely",
        "rationale": "reason",
    }

    def fake_post(url, json=None, timeout=None, **kwargs):  # noqa: A002 - mirror httpx.post
        return _FakeResponse(__import__("json").dumps(payload))

    monkeypatch.setattr(ollama_scorer.httpx, "post", fake_post)

    captured: list[dict] = []
    result = ollama_scorer.score_with_ollama(
        base_url="http://ollama:11434",
        model="llama3.1:8b",
        vulnerability_name="Example RCE",
        description="desc",
        solution="patch",
        cve_list=["CVE-2021-1"],
        cvss_v3=9.8,
        epss_score=0.5,
        is_kev=True,
        node_type="server",
        software_product="ExampleOS",
        normalized_severity="critical",
        on_trace=captured.append,
    )

    assert result is not None
    assert result.bucket == "high"
    assert result.risk_score == 72

    assert len(captured) == 1
    trace = captured[0]
    assert trace["model"] == "llama3.1:8b"
    assert trace["base_url"] == "http://ollama:11434"
    assert "Example RCE" in trace["prompt"]  # the real prompt was captured
    assert trace["options"] == {"temperature": 0, "num_ctx": 4096}
    assert json.loads(trace["raw_response"]) == payload
    assert trace["parsed"] == payload
    assert trace["elapsed_ms"] >= 0
