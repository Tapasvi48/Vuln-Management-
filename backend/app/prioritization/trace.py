"""Optional call-trace collector for a single prioritization run.

`score_dedup_key` (app/prioritization/pipeline.py) makes an ordered set of external calls for
one dedup_key - the intel feeds (KEV, EPSS, exploit intel, NVD/CWE) and then the on-prem model.
Production never cares *how* it got the answer, only the answer, so the hot path passes no
trace. The Prioritization Scoring Trace tool (a testing/demo page) passes a real ScoreTrace to
see the plumbing: which call ran, with what parameters, returning what, and how long it took.

The null-object NULL_TRACE lets every instrumented call site be single-path - `with
trace.step(...) as s:` - with no `if trace is not None` branching. Untraced, a step is just a
context-manager enter/exit plus one small dict, negligible against a feed lookup or an LLM call.
"""

import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field

# Category tags the UI groups/orders steps by.
FEED = "feed"
AI = "ai"
COMPUTE = "compute"


@dataclass
class TraceStep:
    name: str
    category: str  # FEED | AI | COMPUTE
    params: dict
    result: dict
    elapsed_ms: float

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "category": self.category,
            "params": self.params,
            "result": self.result,
            "elapsed_ms": round(self.elapsed_ms, 1),
        }


@dataclass
class ScoreTrace:
    """Records each instrumented call as a TraceStep, in execution order."""

    steps: list[TraceStep] = field(default_factory=list)

    @contextmanager
    def step(self, name: str, category: str, params: dict | None = None) -> Iterator[dict]:
        """Time the wrapped block and record it. Yields a mutable `result` dict the call site
        fills in with a summary of what the call returned (and, for the AI step, the prompt
        and raw response)."""
        result: dict = {}
        started = time.monotonic()
        try:
            yield result
        finally:
            self.steps.append(
                TraceStep(
                    name=name,
                    category=category,
                    params=params or {},
                    result=result,
                    elapsed_ms=(time.monotonic() - started) * 1000,
                )
            )

    def total_elapsed_ms(self) -> float:
        return round(sum(s.elapsed_ms for s in self.steps), 1)

    def as_dicts(self) -> list[dict]:
        return [s.as_dict() for s in self.steps]


class _NullTrace(ScoreTrace):
    """A trace that records nothing - the default on the production scoring path."""

    @contextmanager
    def step(self, name: str, category: str, params: dict | None = None) -> Iterator[dict]:
        yield {}


# Shared, stateless (it never appends), so a single instance is safe across threads.
NULL_TRACE = _NullTrace()
