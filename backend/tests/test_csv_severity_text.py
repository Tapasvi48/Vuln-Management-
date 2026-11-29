"""Tenable Security Center / Tenable.io CSV exports carry Severity as text, not 0-4. Those
rows used to become informational - and informational findings never become unique
vulnerabilities - so a whole scan showed raw findings but no unique ones."""

import pytest

from app.ingestion.nessus_csv_parser import parse_nessus_csv_file

HEADER = "Plugin,Plugin Name,Family,Severity,IP Address,Protocol,Port,DNS Name,CVE\n"


@pytest.mark.parametrize(
    ("value", "expected"),
    [("Critical", 4), ("High", 3), ("Medium", 2), ("Low", 1), ("Info", 0),
     ("Informational", 0), ("4", 4), ("2", 2)],
)
def test_severity_text_or_number(tmp_path, value, expected):
    path = tmp_path / "sc.csv"
    path.write_text(HEADER + f"156327,Apache Log4j RCE,Misc.,{value},10.0.0.10,TCP,8080,app01,CVE-2021-44228\n")
    (finding,) = list(parse_nessus_csv_file(str(path)))
    assert finding.severity == expected
    assert finding.host_ip == "10.0.0.10" and finding.plugin_id == "156327"


def test_unknown_severity_text_falls_back_to_cvss(tmp_path):
    path = tmp_path / "sc.csv"
    path.write_text("Plugin,Plugin Name,Severity,IP Address,CVSS V3 Base Score\n"
                    "1,Thing,Urgent,10.0.0.1,9.8\n")
    (finding,) = list(parse_nessus_csv_file(str(path)))
    assert finding.severity == 4
