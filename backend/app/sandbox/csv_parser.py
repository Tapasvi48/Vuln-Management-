"""Parse the ad-hoc sandbox CSV. Distinct from the Nessus parser: a fixed small column set,
header-mapped case/whitespace-insensitively so 'Vulnerability  Name' and 'vulnerability name'
both map. Vulnerability Name and Node Type are required; the rest are optional."""

import csv
import io

_COLUMN_MAP = {
    "ip address": "ip_address",
    "node/host name": "host_name",
    "node type": "node_type",
    "vulnerability name": "vulnerability_name",
    "severity": "reporter_severity",
    "risk": "reporter_risk",
    "closure action plan": "closure_action_plan",
    "timeline": "timeline",
}
_REQUIRED = {"vulnerability_name", "node_type"}


class SandboxCsvError(ValueError):
    pass


def _norm_header(h: str) -> str:
    return " ".join((h or "").strip().lower().split())


def parse_sandbox_csv(text: str) -> list[dict]:
    # newline="" is mandatory here: real CSVs (Excel/Windows) use CRLF. Without it the csv
    # module raises "_csv.Error: new-line character seen in unquoted field" on a \r\n input,
    # which the string-based StringIO would otherwise pass straight through.
    reader = csv.reader(io.StringIO(text, newline=""))
    rows = list(reader)
    if not rows:
        raise SandboxCsvError("CSV is empty")
    header = [_COLUMN_MAP.get(_norm_header(h)) for h in rows[0]]
    present = {c for c in header if c}
    missing = _REQUIRED - present
    if missing:
        raise SandboxCsvError(f"Missing required column(s): {', '.join(sorted(missing))}")
    out: list[dict] = []
    for raw in rows[1:]:
        if not any((c or "").strip() for c in raw):
            continue
        record = {v: None for v in _COLUMN_MAP.values()}
        for idx, key in enumerate(header):
            if key and idx < len(raw):
                value = (raw[idx] or "").strip()
                record[key] = value or None
        record["node_type"] = record["node_type"] or ""
        out.append(record)
    return out
