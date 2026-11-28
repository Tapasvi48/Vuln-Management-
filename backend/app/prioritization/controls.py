"""Compensating controls: which apply to a finding, and how much they take off its score.

See app/models/risk_context.py::CompensatingControl for the scope shape. This module only
matches; the arithmetic (largest reduction applies, capped) lives in scoring.compute_score.
"""

from dataclasses import dataclass
from datetime import date

from sqlalchemy.orm import Session

from app.models.risk_context import CompensatingControl
from app.prioritization.telecom_catalog import TelecomCatalog, tokenize

SCOPE_LIST_KEYS = ("node_types", "lobs", "cves", "plugin_ids")
MIN_REDUCTION = 5
MAX_REDUCTION = 90


def normalize_scope(scope: dict | None) -> dict:
    scope = scope or {}
    cleaned: dict = {}
    for key in SCOPE_LIST_KEYS:
        values = scope.get(key) or []
        if isinstance(values, str):
            values = values.split(",")
        values = sorted({str(v).strip() for v in values if str(v).strip()})
        if key == "cves":
            values = [v.upper() for v in values]
        if values:
            cleaned[key] = values
    name = str(scope.get("name_contains") or "").strip()
    if name:
        cleaned["name_contains"] = name
    return cleaned


def _norm(text: str | None) -> str:
    return " ".join(tokenize(text))


@dataclass
class FindingFacts:
    """What a control's scope is tested against."""

    node_types: set[str]
    lobs: set[str]
    cves: set[str]
    plugin_ids: set[str]
    vulnerability_name: str


def control_matches(scope: dict, facts: FindingFacts, catalog: TelecomCatalog | None) -> bool:
    scope = normalize_scope(scope)
    if not scope:
        return False
    if "node_types" in scope:
        # A node type in scope matches the inventory value itself or the catalog entry that
        # value resolves to, so "HSS" covers "vHSS-FE" without listing every spelling.
        wanted = {_norm(v) for v in scope["node_types"]}
        wanted_entries = {
            e.id for e in (catalog.match(v) for v in scope["node_types"]) if e
        } if catalog else set()
        actual = {_norm(v) for v in facts.node_types}
        actual_entries = {
            e.id for e in (catalog.match(v) for v in facts.node_types) if e
        } if catalog else set()
        if not (wanted & actual or wanted_entries & actual_entries):
            return False
    if "lobs" in scope and not ({v.lower() for v in scope["lobs"]} & {v.lower() for v in facts.lobs}):
        return False
    if "cves" in scope and not (set(scope["cves"]) & {c.upper() for c in facts.cves}):
        return False
    if "plugin_ids" in scope and not (set(scope["plugin_ids"]) & facts.plugin_ids):
        return False
    if "name_contains" in scope and (
        scope["name_contains"].lower() not in (facts.vulnerability_name or "").lower()
    ):
        return False
    return True


def active_controls(db: Session, today: date | None = None) -> list[CompensatingControl]:
    """Controls that are switched on and not past their review date."""
    today = today or date.today()
    return [
        c
        for c in db.query(CompensatingControl)
        .filter(CompensatingControl.is_active.is_(True))
        .order_by(CompensatingControl.name)
        .all()
        if c.review_by is None or c.review_by >= today
    ]


def applicable_controls(
    controls: list[CompensatingControl], facts: FindingFacts, catalog: TelecomCatalog | None
) -> list[CompensatingControl]:
    return [c for c in controls if control_matches(c.scope or {}, facts, catalog)]


def reduction_for(controls: list[CompensatingControl]) -> float:
    """The largest single reduction, as a fraction. Controls do not stack: two partial
    mitigations of the same weakness are not twice as effective as one."""
    return max((c.reduction_pct for c in controls), default=0) / 100.0
