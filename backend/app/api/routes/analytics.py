"""Vulnerability analytics over time: open / new / remediated, counted three ways, for any
date range, filtered by category and optionally split into series.

The three counts
----------------
  vulnerabilities - every (vulnerability, host) pair: Log4Shell on 40 hosts is 40.
  unique          - deduplicated vulnerabilities (one per vulnerability / node type / LOB).
  cves            - distinct CVE IDs. Lower than unique because many scanner findings
                    (configuration, end of life, weak ciphers) carry no CVE at all.

The three measures
------------------
  new         - first seen inside the period.
  remediated  - fixed inside the period: a host pair when a rescan confirmed it fixed (or
                its vulnerability was closed by hand); a unique vulnerability when it was
                closed; a CVE when the last open vulnerability carrying it was closed.
  open        - still open at the end of each period (a snapshot, not a count of events).

Dates come from the per-host scan replay (app/remediation/lifecycle.py), so "new in July"
means first detected by a scan in July, not uploaded in July.
"""

from collections import defaultdict
from datetime import date, datetime, time, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_db
from app.models.host_scan import VulnHostState
from app.models.solution_status import RESOLVED, STATUS_LABELS
from app.models.vulnerability_group import VulnerabilityGroup

router = APIRouter(prefix="/api/analytics", tags=["analytics"])

MEASURES = ("open", "new", "remediated")
UNITS = ("vulnerabilities", "unique", "cves")
SPLITS = ("none", "priority", "status", "lob", "oem_vendor", "node_type")
PRIORITY_ORDER = ["critical", "high", "medium", "low", "unscored"]


class SeriesPoint(BaseModel):
    period_start: date
    period_end: date
    values: dict[str, int]
    total: int


class AnalyticsOut(BaseModel):
    measure: str
    unit: str
    interval: str
    date_from: date
    date_to: date
    split_by: str
    series_keys: list[str]
    points: list[SeriesPoint]
    # For new / remediated: the sum over the whole range. For open: the value at date_to.
    totals: dict[str, int]  # {"vulnerabilities", "unique", "cves"} for the chosen measure
    by_series: dict[str, int]  # the chosen unit, per series, over the range


class FilterOptions(BaseModel):
    priority: list[str]
    status: list[dict]
    lob: list[str]
    oem_vendor: list[str]
    node_type: list[str]


def _attr(group: VulnerabilityGroup, split: str) -> str:
    if split == "priority":
        return group.priority_bucket or "unscored"
    if split == "status":
        return STATUS_LABELS.get(group.solution_status, group.solution_status)
    if split == "lob":
        return group.lob or "Unassigned"
    if split == "oem_vendor":
        return group.oem_vendor or "Unknown OEM"
    if split == "node_type":
        return group.node_type or "Unclassified"
    return "All"


def _periods(start: date, end: date, interval: str) -> list[tuple[date, date]]:
    out = []
    cursor = start
    if interval == "week":
        cursor = start - timedelta(days=start.weekday())
    elif interval == "month":
        cursor = start.replace(day=1)
    while cursor <= end:
        if interval == "day":
            nxt = cursor + timedelta(days=1)
        elif interval == "week":
            nxt = cursor + timedelta(days=7)
        else:
            nxt = (cursor.replace(day=28) + timedelta(days=4)).replace(day=1)
        out.append((max(cursor, start), min(nxt - timedelta(days=1), end)))
        cursor = nxt
    return out


def _auto_interval(start: date, end: date) -> str:
    days = (end - start).days + 1
    return "day" if days <= 31 else "week" if days <= 183 else "month"


def _ts(d: date, end_of_day: bool = False) -> datetime:
    return datetime.combine(d, time.max if end_of_day else time.min, tzinfo=timezone.utc)


def _filtered_groups(db: Session, priority, status, lob, oem, node_type) -> list[VulnerabilityGroup]:
    query = db.query(VulnerabilityGroup)
    if lob:
        query = query.filter(VulnerabilityGroup.lob.in_(lob))
    if node_type:
        query = query.filter(VulnerabilityGroup.node_type.in_(node_type))
    if status:
        query = query.filter(VulnerabilityGroup.solution_status.in_(status))
    groups = query.all()
    if oem:
        groups = [g for g in groups if (g.oem_vendor or "Unknown OEM") in oem]
    if priority:
        groups = [g for g in groups if (g.priority_bucket or "unscored") in priority]
    return groups


@router.get("/options", response_model=FilterOptions)
def options(db: Session = Depends(get_db)) -> FilterOptions:
    rows = db.query(VulnerabilityGroup.lob, VulnerabilityGroup.oem_vendor, VulnerabilityGroup.node_type).all()
    return FilterOptions(
        priority=PRIORITY_ORDER,
        status=[{"value": k, "label": v} for k, v in STATUS_LABELS.items()],
        lob=sorted({r[0] for r in rows if r[0]}),
        oem_vendor=sorted({r[1] or "Unknown OEM" for r in rows}),
        node_type=sorted({r[2] for r in rows if r[2]}),
    )


@router.get("", response_model=AnalyticsOut)
def analytics(
    measure: str = "new",
    unit: str = "vulnerabilities",
    date_from: date | None = None,
    date_to: date | None = None,
    interval: str = "auto",
    split_by: str = "none",
    priority: list[str] = Query(default=[]),
    status: list[str] = Query(default=[]),
    lob: list[str] = Query(default=[]),
    oem_vendor: list[str] = Query(default=[]),
    node_type: list[str] = Query(default=[]),
    db: Session = Depends(get_db),
) -> AnalyticsOut:
    if measure not in MEASURES or unit not in UNITS or split_by not in SPLITS:
        raise HTTPException(status_code=400, detail="Unknown measure, unit or split.")
    today = datetime.now(timezone.utc).date()
    date_to = min(date_to or today, today)
    date_from = date_from or (date_to - timedelta(days=29))
    if date_from > date_to:
        raise HTTPException(status_code=400, detail="'From' is after 'To'.")
    if interval not in ("day", "week", "month"):
        interval = _auto_interval(date_from, date_to)
    periods = _periods(date_from, date_to, interval)

    groups = _filtered_groups(db, priority, status, lob, oem_vendor, node_type)
    by_key = {g.group_key: g for g in groups}

    def resolved_at(g: VulnerabilityGroup):
        return g.resolved_at if g.solution_status == RESOLVED else None

    # Events per unit: (attribute, started, ended) where ended = remediated time or None.
    pairs: list[tuple[str, datetime | None, datetime | None]] = []
    seen_keys = set()
    if by_key:
        for st in db.query(VulnHostState).filter(VulnHostState.group_key.in_(list(by_key))).all():
            g = by_key[st.group_key]
            seen_keys.add(st.group_key)
            ended = st.fixed_at if st.status == "fixed" else resolved_at(g)
            pairs.append((_attr(g, split_by), st.first_seen_at or g.first_seen_at, ended))
    for g in groups:  # vulnerabilities with no per-host history: count their hosts
        if g.group_key not in seen_keys:
            for _ in range(max(1, g.host_count or 0)):
                pairs.append((_attr(g, split_by), g.first_seen_at, resolved_at(g)))

    uniques = [(_attr(g, split_by), g.first_seen_at, resolved_at(g)) for g in groups]

    cve_groups: dict[tuple[str, str], list[VulnerabilityGroup]] = defaultdict(list)
    for g in groups:
        for cve in {c.upper() for c in (g.cve_list or [])}:
            cve_groups[(cve, _attr(g, split_by))].append(g)
    cves = []
    for (_cve, attr), gs in cve_groups.items():
        starts = [g.first_seen_at for g in gs if g.first_seen_at]
        ends = [resolved_at(g) for g in gs]
        cves.append((attr, min(starts) if starts else None, None if any(e is None for e in ends) else max(ends)))

    data = {"vulnerabilities": pairs, "unique": uniques, "cves": cves}

    # The headline totals never depend on the split: a CVE carried by a critical and a high
    # vulnerability is one CVE, even though the split chart shows it under both.
    unsplit_cves = []
    cve_all: dict[str, list[VulnerabilityGroup]] = defaultdict(list)
    for g in groups:
        for cve in {c.upper() for c in (g.cve_list or [])}:
            cve_all[cve].append(g)
    for gs in cve_all.values():
        starts = [g.first_seen_at for g in gs if g.first_seen_at]
        ends = [resolved_at(g) for g in gs]
        unsplit_cves.append(("All", min(starts) if starts else None,
                             None if any(e is None for e in ends) else max(ends)))
    totals_data = {"vulnerabilities": pairs, "unique": uniques, "cves": unsplit_cves}

    def count(items, start: datetime, end: datetime) -> dict[str, int]:
        out: dict[str, int] = defaultdict(int)
        for attr, began, ended in items:
            if measure == "new":
                hit = began is not None and start <= began <= end
            elif measure == "remediated":
                hit = ended is not None and start <= ended <= end
            else:  # open at the end of the period
                hit = began is not None and began <= end and (ended is None or ended > end)
            if hit:
                out[attr] += 1
        return out

    points = []
    keys: set[str] = set()
    for p_start, p_end in periods:
        values = dict(count(data[unit], _ts(p_start), _ts(p_end, True)))
        keys.update(values)
        points.append(SeriesPoint(period_start=p_start, period_end=p_end, values=values,
                                  total=sum(values.values())))

    range_start, range_end = _ts(date_from), _ts(date_to, True)
    if measure == "open":
        totals = {u: sum(count(totals_data[u], range_end, range_end).values()) for u in UNITS}
        by_series = dict(count(data[unit], range_end, range_end))
    else:
        totals = {u: sum(count(totals_data[u], range_start, range_end).values()) for u in UNITS}
        by_series = dict(count(data[unit], range_start, range_end))

    order = PRIORITY_ORDER if split_by == "priority" else None
    series_keys = sorted(keys | set(by_series), key=lambda k: (order.index(k) if order and k in order else 99, -by_series.get(k, 0), k))
    return AnalyticsOut(
        measure=measure, unit=unit, interval=interval, date_from=date_from, date_to=date_to,
        split_by=split_by, series_keys=series_keys, points=points, totals=totals,
        by_series=by_series,
    )
