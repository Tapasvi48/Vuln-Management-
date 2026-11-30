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


USER_HEADER = ("S.No.,IP Address,Vulnerability Name,Severity,Protocol,Port,Synopsis,Description,"
               "Steps to Remediate,Plugin Text,See Also,CVE,Exploit Ease,Plugin ID,First Discovered,"
               "Last Observed,Vuln Publication Date,Patch Publication Date,Remarks\n")
USER_ROW = ('1,10.1.1.5,OpenSSH < 9.6 Multiple Vulnerabilities,High,TCP,22,The SSH server is affected.,'
            'Long description.,Upgrade to OpenSSH 9.6.,Version : 8.2,https://www.openssh.com/txt/release-9.6,'
            '"CVE-2023-48795, CVE-2023-51384",Exploits are available,187201,2024-01-02,2026-11-20,'
            '2023-12-18,2023-12-18,Vendor ticket raised\n')


def _check(f):
    assert f.plugin_name == "OpenSSH < 9.6 Multiple Vulnerabilities"
    assert f.plugin_id == "187201" and f.severity == 3 and f.host_ip == "10.1.1.5"
    assert f.cve_list == ["CVE-2023-48795", "CVE-2023-51384"]
    assert f.solution == "Upgrade to OpenSSH 9.6." and f.plugin_output == "Version : 8.2"
    assert f.raw_row["synopsis"] == "The SSH server is affected."
    assert f.raw_row["see_also"].startswith("https://www.openssh.com")
    assert f.raw_row["last_observed"].startswith("2026-11-20") and f.raw_row["remarks"] == "Vendor ticket raised"
    assert f.raw_row["port"] == "22"


def test_vulnerability_name_and_extra_columns_csv(tmp_path):
    path = tmp_path / "scan.csv"
    path.write_text(USER_HEADER + USER_ROW)
    (finding,) = list(parse_nessus_csv_file(str(path)))
    _check(finding)


def test_same_columns_from_excel(tmp_path):
    import csv
    import io

    from openpyxl import Workbook

    from app.ingestion.nessus_csv_parser import parse_nessus_xlsx_file

    wb = Workbook()
    ws = wb.active
    ws.append(["Tenable scan report"])  # title line above the table
    for row in csv.reader(io.StringIO(USER_HEADER + USER_ROW)):
        ws.append([int(v) if v.isdigit() and len(v) > 3 else v for v in row])
    path = tmp_path / "scan.xlsx"
    wb.save(path)
    (finding,) = list(parse_nessus_xlsx_file(str(path)))
    _check(finding)


def test_missing_name_falls_back_to_the_plugin_id(tmp_path):
    path = tmp_path / "scan.csv"
    path.write_text("Plugin ID,Severity,IP Address\n1001,High,10.0.0.1\n")
    (finding,) = list(parse_nessus_csv_file(str(path)))
    assert finding.plugin_name == "Plugin 1001"


def test_report_lines_above_the_header_are_skipped(tmp_path):
    path = tmp_path / "scan.csv"
    path.write_text("Tenable report,Generated 2026-11-30,Scope: Core,Analyst X\n\n" + USER_HEADER + USER_ROW)
    (finding,) = list(parse_nessus_csv_file(str(path)))
    _check(finding)


def test_excel_with_a_summary_row_and_sheet(tmp_path):
    import csv
    import io

    from openpyxl import Workbook

    from app.ingestion.nessus_csv_parser import parse_nessus_xlsx_file

    wb = Workbook()
    summary = wb.active
    summary.title = "Summary"
    summary.append(["Total", "Critical", "High", "Medium"])
    data = wb.create_sheet("Vulnerabilities")
    data.append(["Report", "Core network", "2026-11-30", "Tenable SC"])  # 4 cells, not the header
    for row in csv.reader(io.StringIO(USER_HEADER + USER_ROW)):
        data.append(row)
    path = tmp_path / "scan.xlsx"
    wb.save(path)
    (finding,) = list(parse_nessus_xlsx_file(str(path)))
    _check(finding)


def test_utf16_csv(tmp_path):
    path = tmp_path / "scan.csv"
    path.write_bytes((USER_HEADER + USER_ROW).encode("utf-16"))
    (finding,) = list(parse_nessus_csv_file(str(path)))
    _check(finding)
