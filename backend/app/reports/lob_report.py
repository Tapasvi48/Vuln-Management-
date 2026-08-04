"""Per-LOB vulnerability report as a PDF, built with ReportLab.

ReportLab (pure-Python, no system libraries) rather than WeasyPrint (which needs Pango/Cairo
in the image) - the deployment cost is zero and the layout here is tabular, which is
ReportLab's strength. The report is generated on demand from live data, streamed straight to
the caller; nothing is written to disk.

The content is deliberately the same story the app tells on screen, in the order a reader of
a static document needs it: what this covers, the severity and remediation posture at a
glance, who owns the worst of it, then the ranked table. A report that says something the UI
does not would just be a second source of truth to keep in sync.
"""

import io
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
_SEVERITY_RANK = {s: i for i, s in enumerate(_SEVERITY_ORDER)}
_SEVERITY_HEX = {
    "critical": colors.HexColor("#b3261e"),
    "high": colors.HexColor("#d97706"),
    "medium": colors.HexColor("#ca8a04"),
    "low": colors.HexColor("#16a34a"),
    "info": colors.HexColor("#64748b"),
}
_INK = colors.HexColor("#0f172a")
_MUTED = colors.HexColor("#64748b")
_LINE = colors.HexColor("#e2e8f0")

_TABLE_CAP = 60


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "vpTitle", parent=base["Title"], fontSize=20, textColor=_INK, spaceAfter=2,
            alignment=TA_LEFT,
        ),
        "subtitle": ParagraphStyle(
            "vpSub", parent=base["Normal"], fontSize=10, textColor=_MUTED, spaceAfter=10,
        ),
        "h2": ParagraphStyle(
            "vpH2", parent=base["Heading2"], fontSize=12, textColor=_INK, spaceBefore=14,
            spaceAfter=6,
        ),
        "body": ParagraphStyle("vpBody", parent=base["Normal"], fontSize=9.5, textColor=_INK, leading=14),
        "cell": ParagraphStyle("vpCell", parent=base["Normal"], fontSize=8.5, textColor=_INK, leading=11),
        "cellMuted": ParagraphStyle("vpCellM", parent=base["Normal"], fontSize=8.5, textColor=_MUTED, leading=11),
    }


def _severity_counts(groups) -> dict[str, int]:
    counts: dict[str, int] = {}
    for g in groups:
        counts[g.max_severity] = counts.get(g.max_severity, 0) + 1
    return counts


def render_lob_report(
    *,
    lob_name: str | None,
    groups: list,
    total_hosts: int,
) -> bytes:
    """Build the PDF for `groups` (already scoped to the LOB) and return the raw bytes.

    `groups` are ORM VulnerabilityGroup rows; only attributes are read, so a detached list is
    fine. Sorted here, not by the caller, so the on-page order is guaranteed.
    """
    styles = _styles()
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4,
        leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
        title=f"Vulnerability report — {lob_name or 'All lines of business'}",
    )

    story = []
    scope = lob_name or "All lines of business"
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    story.append(Paragraph(f"Vulnerability report — {scope}", styles["title"]))
    story.append(Paragraph(f"Generated {generated}", styles["subtitle"]))
    story.append(HRFlowable(width="100%", thickness=1, color=_LINE, spaceAfter=10))

    # --- posture KPIs -----------------------------------------------------------------
    counts = _severity_counts(groups)
    open_groups = [g for g in groups if g.solution_status != "resolved"]
    resolved = len(groups) - len(open_groups)
    kev = sum(1 for g in groups if g.is_kev or (g.exploit_sources or []))
    story.append(
        _kpi_block(
            styles, len(groups), len(open_groups), counts.get("critical", 0),
            kev, resolved, total_hosts,
        )
    )

    # --- severity breakdown -----------------------------------------------------------
    story.append(Paragraph("Severity breakdown", styles["h2"]))
    sev_rows = [["Severity", "Count"]]
    for sev in _SEVERITY_ORDER:
        if counts.get(sev):
            sev_rows.append([sev.capitalize(), str(counts[sev])])
    sev_table = Table(sev_rows, colWidths=[40 * mm, 20 * mm])
    sev_style = [
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("TEXTCOLOR", (0, 0), (-1, 0), _MUTED),
        ("LINEBELOW", (0, 0), (-1, 0), 0.75, _LINE),
        ("LINEBELOW", (0, 1), (-1, -1), 0.4, _LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]
    for i, sev in enumerate([s for s in _SEVERITY_ORDER if counts.get(s)], start=1):
        sev_style.append(("TEXTCOLOR", (0, i), (0, i), _SEVERITY_HEX[sev]))
        sev_style.append(("FONTNAME", (0, i), (0, i), "Helvetica-Bold"))
    sev_table.setStyle(TableStyle(sev_style))
    story.append(sev_table)

    # --- ranked table -----------------------------------------------------------------
    story.append(Paragraph("Vulnerabilities, most urgent first", styles["h2"]))
    ordered = sorted(
        groups,
        key=lambda g: (
            g.ai_rank if g.ai_rank is not None else 1 << 30,
            _SEVERITY_RANK.get(g.max_severity, 9),
            -(g.risk_score or 0),
        ),
    )
    header = ["#", "Severity", "Vulnerability", "CVE", "Hosts", "Risk", "Status"]
    rows = [header]
    for i, g in enumerate(ordered[:_TABLE_CAP], start=1):
        rows.append([
            Paragraph(str(g.ai_rank if g.ai_rank is not None else i), styles["cellMuted"]),
            Paragraph(f'<b>{g.max_severity.upper()}</b>', styles["cell"]),
            Paragraph(_esc(g.vulnerability_name), styles["cell"]),
            Paragraph(_esc((g.cve_list or [""])[0]), styles["cellMuted"]),
            Paragraph(str(g.host_count), styles["cell"]),
            Paragraph("" if g.risk_score is None else f"{g.risk_score:.0f}", styles["cell"]),
            Paragraph(_esc(g.solution_status.replace("_", " ")), styles["cellMuted"]),
        ])
    table = Table(rows, colWidths=[8 * mm, 18 * mm, 74 * mm, 26 * mm, 12 * mm, 12 * mm, 28 * mm], repeatRows=1)
    tstyle = [
        ("TEXTCOLOR", (0, 0), (-1, 0), _MUTED),
        ("FONTSIZE", (0, 0), (-1, 0), 8),
        ("LINEBELOW", (0, 0), (-1, 0), 0.75, _LINE),
        ("LINEBELOW", (0, 1), (-1, -1), 0.3, _LINE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]
    for i, g in enumerate(ordered[:_TABLE_CAP], start=1):
        tstyle.append(("TEXTCOLOR", (1, i), (1, i), _SEVERITY_HEX.get(g.max_severity, _MUTED)))
    table.setStyle(TableStyle(tstyle))
    story.append(table)

    if len(ordered) > _TABLE_CAP:
        story.append(Spacer(1, 4))
        story.append(Paragraph(f"… and {len(ordered) - _TABLE_CAP} more not shown in this report.", styles["cellMuted"]))

    doc.build(story)
    return buffer.getvalue()


def _kpi_block(styles, total, open_count, critical, kev, resolved, hosts):
    """Six KPI cells in a single row."""
    cell = lambda value, label, tone: [
        Paragraph(f'<font size=15 color="#{tone.hexval()[2:]}"><b>{value}</b></font>', styles["body"]),
        Paragraph(label, styles["cellMuted"]),
    ]
    data = [[
        cell(str(total), "Vulnerabilities", _INK),
        cell(str(open_count), "Open", _SEVERITY_HEX["high"]),
        cell(str(critical), "Critical", _SEVERITY_HEX["critical"]),
        cell(str(kev), "Exploited", _SEVERITY_HEX["critical"]),
        cell(str(resolved), "Remediated", _SEVERITY_HEX["low"]),
        cell(str(hosts), "Hosts", _INK),
    ]]
    # Flatten each cell (a 2-item list of paragraphs) into a stacked mini-table per column.
    flat = [[Table([[p] for p in c], style=[("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 1)]) for c in data[0]]]
    t = Table(flat, colWidths=[29 * mm] * 6)
    t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 2)]))
    return t


def _esc(text: str | None) -> str:
    if not text:
        return ""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
