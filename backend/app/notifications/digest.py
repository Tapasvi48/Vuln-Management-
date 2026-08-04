"""Renders a digest email from an EmailTemplate against a set of VulnerabilityGroups.

Two outputs, always produced together: a plain-text body and an HTML body. The template is
now authored in a rich editor (frontend/src/components/email/MergeFieldEditor.tsx) so its
`body` is HTML; the plain-text version is derived from it as the multipart fallback every
mail client must fall back to when it cannot or will not render HTML. See email_sender.py,
which attaches both.

Placeholders in subject/body: {{lob}}, {{count}}, {{date}}, {{severity_breakdown}}, {{table}}.
They are literal tokens, so they survive rich-text editing untouched and are replaced here.
`{{table}}` expands to a real HTML table in the HTML body and an aligned text block in the
plain-text one.
"""

import re
from datetime import date
from html import escape

from app.models.solution_status import (
    RESOLVED,
    SOLUTION_AVAILABLE,
    SOLUTION_NOT_AVAILABLE,
)

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {severity: rank for rank, severity in enumerate(SEVERITY_ORDER)}

_TABLE_CAP = 50

# The severity swatch colours, matched to the app's own scale so the email reads as the same
# product. Inline styles only - email clients strip <style> blocks and external CSS.
_SEVERITY_HTML = {
    "critical": "#b3261e",
    "high": "#d97706",
    "medium": "#ca8a04",
    "low": "#16a34a",
    "info": "#64748b",
}


def _severity_breakdown(groups) -> list[tuple[str, int]]:
    counts: dict[str, int] = {}
    for group in groups:
        counts[group.max_severity] = counts.get(group.max_severity, 0) + 1
    return [(severity, counts[severity]) for severity in SEVERITY_ORDER if counts.get(severity)]


def _ordered(groups):
    return sorted(groups, key=lambda g: (SEVERITY_RANK.get(g.max_severity, 99), -g.host_count))


def _table_text(groups) -> str:
    ordered = _ordered(groups)
    lines = [
        f"[{g.max_severity.upper()}] {g.vulnerability_name} — {g.host_count} hosts ({g.lob})"
        for g in ordered[:_TABLE_CAP]
    ]
    if len(ordered) > _TABLE_CAP:
        lines.append(f"… and {len(ordered) - _TABLE_CAP} more")
    return "\n".join(lines)


def _table_html(groups) -> str:
    ordered = _ordered(groups)
    if not ordered:
        return ""
    header = (
        '<tr>'
        '<th align="left" style="padding:6px 10px;border-bottom:2px solid #e2e8f0;font-size:12px;'
        'text-transform:uppercase;letter-spacing:.04em;color:#64748b;">Severity</th>'
        '<th align="left" style="padding:6px 10px;border-bottom:2px solid #e2e8f0;font-size:12px;'
        'text-transform:uppercase;letter-spacing:.04em;color:#64748b;">Vulnerability</th>'
        '<th align="right" style="padding:6px 10px;border-bottom:2px solid #e2e8f0;font-size:12px;'
        'text-transform:uppercase;letter-spacing:.04em;color:#64748b;">Hosts</th>'
        '<th align="left" style="padding:6px 10px;border-bottom:2px solid #e2e8f0;font-size:12px;'
        'text-transform:uppercase;letter-spacing:.04em;color:#64748b;">LOB</th>'
        '</tr>'
    )
    rows = []
    for g in ordered[:_TABLE_CAP]:
        colour = _SEVERITY_HTML.get(g.max_severity, "#64748b")
        rows.append(
            '<tr>'
            f'<td style="padding:6px 10px;border-bottom:1px solid #f1f5f9;">'
            f'<span style="display:inline-block;padding:2px 8px;border-radius:4px;background:{colour};'
            f'color:#fff;font-size:11px;font-weight:600;text-transform:uppercase;">'
            f'{escape(g.max_severity)}</span></td>'
            f'<td style="padding:6px 10px;border-bottom:1px solid #f1f5f9;font-size:13px;'
            f'color:#0f172a;">{escape(g.vulnerability_name)}</td>'
            f'<td align="right" style="padding:6px 10px;border-bottom:1px solid #f1f5f9;'
            f'font-size:13px;color:#334155;">{g.host_count}</td>'
            f'<td style="padding:6px 10px;border-bottom:1px solid #f1f5f9;font-size:13px;'
            f'color:#334155;">{escape(g.lob)}</td>'
            '</tr>'
        )
    extra = ""
    if len(ordered) > _TABLE_CAP:
        extra = (
            f'<tr><td colspan="4" style="padding:8px 10px;font-size:12px;color:#64748b;">'
            f'… and {len(ordered) - _TABLE_CAP} more</td></tr>'
        )
    return (
        '<table role="presentation" cellspacing="0" cellpadding="0" '
        'style="width:100%;border-collapse:collapse;margin-top:6px;">'
        f'{header}{"".join(rows)}{extra}</table>'
    )


def _html_to_text(html: str) -> str:
    """A readable plain-text fallback from the HTML body.

    Not a full HTML parser and does not need to be - the editor emits a small, known tag set
    (p, br, strong/em, ul/ol/li, h1-3, a). Block tags become newlines, list items get a
    bullet, links keep their text, everything else is stripped and entities are unescaped.
    This is the multipart alternative, so it only has to be legible, not pixel-faithful.
    """
    text = html
    text = re.sub(r"(?i)<\s*(br|/p|/div|/h[1-6])\s*/?>", "\n", text)
    text = re.sub(r"(?i)<\s*li[^>]*>", "\n• ", text)
    text = re.sub(r"(?i)<\s*/li\s*>", "", text)
    text = re.sub(r"<[^>]+>", "", text)
    from html import unescape

    text = unescape(text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def render_digest(*, template, groups, lob_name: str | None) -> tuple[str, str, str]:
    """Render (subject, text_body, html_body) for `groups` under `template`.

    The template body is HTML. Tokens are replaced in both the HTML output and the derived
    plain-text fallback, so a client showing either sees the substituted values.
    """
    lob_label = lob_name or "All lines of business"
    count = len(groups)
    breakdown_str = " · ".join(f"{n} {sev}" for sev, n in _severity_breakdown(groups))
    today = date.today().strftime("%Y-%m-%d")

    def subst(text: str, table: str) -> str:
        return (
            text.replace("{{lob}}", lob_label)
            .replace("{{count}}", str(count))
            .replace("{{date}}", today)
            .replace("{{severity_breakdown}}", breakdown_str)
            .replace("{{table}}", table)
        )

    # Subject is always plain text - never inject a table into it.
    subject = subst(template.subject, "")

    has_table_token = "{{table}}" in template.body

    # HTML body: substitute the HTML table, frame it, append the table if the author left it out.
    html_body = subst(template.body, _table_html(groups))
    if not has_table_token and groups:
        html_body = html_body + "<br>" + _table_html(groups)
    html_doc = (
        '<div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;'
        'font-size:14px;line-height:1.6;color:#0f172a;max-width:680px;margin:0 auto;">'
        f'{html_body}</div>'
    )

    # Plain-text fallback: strip the authored HTML to text FIRST, then substitute the *text*
    # table into it. Deriving text from the HTML-with-table (an earlier bug) fused the table
    # cells into one run - the aligned text table has to be built on its own, not scraped out
    # of markup.
    text_source = template.body.replace("{{table}}", "TABLE")
    text_body = subst(_html_to_text(text_source), "")
    text_table = _table_text(groups)
    text_body = text_body.replace("TABLE", "\n" + text_table)
    if not has_table_token and text_table:
        text_body = text_body.rstrip("\n") + "\n\n" + text_table

    return subject, text_body, html_doc
