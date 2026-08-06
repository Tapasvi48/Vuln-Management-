import pytest

from app.sandbox.csv_parser import SandboxCsvError, parse_sandbox_csv

_CSV = (
    "IP Address,Node/Host Name,Node Type,Vulnerability  Name,Severity,Risk,Closure Action Plan,Timeline\n"
    "10.0.0.1,db01,database,RLSA-2024:1234,High,Medium,Patch,2026-09-01\n")


def test_parses_row():
    rows = parse_sandbox_csv(_CSV)
    assert len(rows) == 1
    r = rows[0]
    assert r["ip_address"] == "10.0.0.1" and r["host_name"] == "db01"
    assert r["node_type"] == "database" and r["vulnerability_name"] == "RLSA-2024:1234"
    assert r["reporter_severity"] == "High" and r["closure_action_plan"] == "Patch"


def test_parses_crlf_windows_line_endings():
    # Excel/Windows exports use \r\n; the parser must not mis-read a CR inside an unquoted
    # field (regression for the "new-line character seen in unquoted field" 500 on upload).
    crlf = (
        "IP Address,Node Type,Vulnerability Name,Severity\r\n"
        "10.0.0.2,server,CVE-2021-44228,High\r\n"
    )
    rows = parse_sandbox_csv(crlf)
    assert len(rows) == 1
    assert rows[0]["ip_address"] == "10.0.0.2"
    assert rows[0]["node_type"] == "server"
    assert rows[0]["vulnerability_name"] == "CVE-2021-44228"


def test_missing_required_column_raises():
    with pytest.raises(SandboxCsvError):
        parse_sandbox_csv("IP Address,Severity\n1.2.3.4,High\n")
