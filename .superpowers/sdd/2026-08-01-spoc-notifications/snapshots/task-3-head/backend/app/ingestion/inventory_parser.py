"""Parse an uploaded inventory spreadsheet (CSV or XLSX) into columns + row dicts.

Used by the inventory upload endpoint (to detect columns for the mapping UI) and by the
matcher (to iterate rows). Values are coerced to stripped strings; blank cells become "".
"""

import csv
import io

from openpyxl import load_workbook


def _clean(value) -> str:
    if value is None:
        return ""
    return str(value).strip()


def parse_inventory(contents: bytes, file_format: str) -> tuple[list[str], list[dict[str, str]]]:
    """Returns (columns, rows). Each row is a dict keyed by column header."""
    if file_format == "csv":
        return _parse_csv(contents)
    if file_format == "xlsx":
        return _parse_xlsx(contents)
    raise ValueError(f"Unsupported inventory format '{file_format}'")


def _parse_csv(contents: bytes) -> tuple[list[str], list[dict[str, str]]]:
    text = contents.decode("utf-8-sig", errors="replace")
    reader = csv.reader(io.StringIO(text))
    try:
        header = next(reader)
    except StopIteration:
        return [], []
    columns = [_clean(h) for h in header]
    rows: list[dict[str, str]] = []
    for raw in reader:
        if not any(_clean(cell) for cell in raw):
            continue
        rows.append({col: _clean(raw[i]) if i < len(raw) else "" for i, col in enumerate(columns)})
    return columns, rows


def _parse_xlsx(contents: bytes) -> tuple[list[str], list[dict[str, str]]]:
    workbook = load_workbook(io.BytesIO(contents), read_only=True, data_only=True)
    sheet = workbook.active
    if sheet is None:
        return [], []

    rows_iter = sheet.iter_rows(values_only=True)
    try:
        header = next(rows_iter)
    except StopIteration:
        return [], []
    columns = [_clean(h) for h in header]
    rows: list[dict[str, str]] = []
    for raw in rows_iter:
        if raw is None or not any(_clean(cell) for cell in raw):
            continue
        rows.append(
            {col: _clean(raw[i]) if i < len(raw) else "" for i, col in enumerate(columns)}
        )
    workbook.close()
    return columns, rows
