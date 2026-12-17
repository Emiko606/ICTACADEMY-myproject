"""Generate a self-contained HTML report.

Every value taken from a scanned file is HTML-escaped. The report contains
no scripts, external resources or clickable links.
"""

import html
import json
from typing import Any

from core.config import APP_TITLE, APP_VERSION, DISCLAIMER
from core.models import ScanResult

COLOURS = {
    "INFO": "#5f6b7a",
    "LOW": "#2e7d32",
    "GUARDED": "#1565c0",
    "MEDIUM": "#a66300",
    "MODERATE": "#a66300",
    "HIGH": "#c2410c",
    "CRITICAL": "#b91c1c",
}

STYLE = """
body { font-family: Segoe UI, Arial, sans-serif; margin: 2rem auto;
       max-width: 960px; padding: 0 1rem; color: #1f2933; }
h1 { font-size: 1.5rem; }
h2 { border-bottom: 2px solid #d9e2ec; padding-bottom: .3rem; margin-top: 2rem; }
table { border-collapse: collapse; width: 100%; table-layout: fixed; }
th, td { border: 1px solid #d9e2ec; padding: .5rem; text-align: left;
         vertical-align: top; overflow-wrap: anywhere; }
th { width: 28%; background: #f0f4f8; }
.badge { color: #fff; padding: .15rem .6rem; border-radius: 4px; font-weight: 600; }
.finding { border: 1px solid #d9e2ec; border-radius: 6px; padding: 0 1rem;
           margin-bottom: 1rem; }
.note { background: #fff8e1; border-left: 4px solid #a66300; padding: .8rem; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; background: #f0f4f8;
      padding: .8rem; }
"""


def _escape(value: Any) -> str:
    """Convert any value to HTML-safe text."""
    return html.escape(str(value), quote=True)


def _badge(label: str) -> str:
    """Return a coloured severity or classification label."""
    colour = COLOURS.get(label, "#5f6b7a")
    return f'<span class="badge" style="background:{colour}">{_escape(label)}</span>'


def _table(rows: list[tuple[str, Any]]) -> str:
    """Build a two-column table."""
    body = "".join(
        f"<tr><th>{_escape(name)}</th><td>{_escape(value)}</td></tr>"
        for name, value in rows
    )
    return f"<table>{body}</table>"


def _list(items: list[str]) -> str:
    """Build a bulleted list."""
    return "<ul>" + "".join(f"<li>{_escape(item)}</li>" for item in items) + "</ul>"


def _findings_section(result: ScanResult) -> str:
    """Render every finding with its score contribution."""
    if not result.findings:
        return "<p>No indicators were detected by the implemented checks.</p>"

    blocks = []
    for finding in result.findings:
        parts = [
            '<div class="finding">',
            f"<h3>{_badge(finding.severity.value)} {_escape(finding.title)} "
            f"(+{finding.points} points)</h3>",
            f"<p>{_escape(finding.description)}</p>",
            f"<p><small>Rule: {_escape(finding.rule_id)} | "
            f"Category: {_escape(finding.category)}</small></p>",
        ]
        if finding.evidence:
            parts.append("<strong>Evidence</strong>" + _list(finding.evidence))
        if finding.recommendation:
            parts.append(f"<p><em>{_escape(finding.recommendation)}</em></p>")
        parts.append("</div>")
        blocks.append("".join(parts))
    return "".join(blocks)


def generate_html_report(result: ScanResult) -> bytes:
    """Return the scan result as a UTF-8 encoded HTML page."""
    metadata = result.metadata
    identification = result.identification

    file_rows = [
        ("File name", metadata.filename),
        ("Size", f"{metadata.size_human} ({metadata.size_bytes} bytes)"),
        ("Extension", metadata.extension or "(none)"),
        ("Detected type", identification.detected_type.value),
        ("Identification", f"{identification.description} "
                           f"({identification.confidence} confidence)"),
        ("Extension mismatch", "Yes" if identification.mismatch else "No"),
        ("MIME type", metadata.mime_type),
        ("Scanned at (UTC)", metadata.scanned_at),
        ("MD5", result.hashes.md5),
        ("SHA-256", result.hashes.sha256),
    ]

    notices = list(result.errors)
    if result.incomplete:
        notices.insert(0, "ANALYSIS INCOMPLETE: a low score does not mean the file is safe.")
    notice_html = f'<div class="note">{_list(notices)}</div>' if notices else ""

    details = json.dumps(result.details, indent=2, ensure_ascii=False, default=str)

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>DRUID Report - {_escape(metadata.filename)}</title>
<style>{STYLE}</style>
</head>
<body>
<h1>{_escape(APP_TITLE)}</h1>
<p>Security report, version {_escape(APP_VERSION)}</p>
<h2>Risk assessment</h2>
<p><strong>Score: {result.score}/100</strong> {_badge(result.classification.value)}</p>
{notice_html}
<h2>File information</h2>
{_table(file_rows)}
<h2>Findings</h2>
{_findings_section(result)}
<h2>Recommendations</h2>
{_list(result.recommendations)}
<h2>Format-specific details</h2>
<pre>{_escape(details)}</pre>
<p class="note">{_escape(DISCLAIMER)}</p>
</body>
</html>
"""
    return page.encode("utf-8", errors="replace")