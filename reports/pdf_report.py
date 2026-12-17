"""Generate a PDF report with ReportLab.

All text from scanned files is escaped before it reaches ReportLab, which
would otherwise interpret it as markup. The built-in PDF fonts support only
Western characters, so other characters appear as escape codes.
"""

import io
import json
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from core.config import APP_TITLE, APP_VERSION, DISCLAIMER
from core.models import ScanResult

MAX_DETAIL_LINES = 300


def _safe(value: Any) -> str:
    """Make a value safe for a ReportLab paragraph."""
    text = "".join(char if char.isprintable() else " " for char in str(value))
    text = text.encode("cp1252", errors="backslashreplace").decode("cp1252")
    return escape(text)


def generate_pdf_report(result: ScanResult) -> bytes:
    """Return the scan result as the bytes of a PDF document."""
    buffer = io.BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
        title="DRUID Security Report",
        author="DRUID",
    )
    styles = getSampleStyleSheet()
    title, heading, subheading = styles["Title"], styles["Heading2"], styles["Heading3"]
    body, code = styles["BodyText"], styles["Code"]
    code.wordWrap = "CJK"  # Allows long unbroken strings to wrap
    code.leftIndent = 0

    story: list[Any] = [
        Paragraph(_safe(APP_TITLE), title),
        Paragraph(f"Security report, version {_safe(APP_VERSION)}", body),
        Paragraph("Risk assessment", heading),
        Paragraph(
            f"<b>Score: {result.score}/100 - {result.classification.value}</b>", body
        ),
    ]

    if result.incomplete:
        story.append(Paragraph(
            "<b>ANALYSIS INCOMPLETE:</b> a low score does not mean the file is safe.",
            body,
        ))
    story.extend(Paragraph(f"Note: {_safe(error)}", body) for error in result.errors)

    metadata = result.metadata
    identification = result.identification
    rows = [
        ("File name", metadata.filename),
        ("Size", f"{metadata.size_human} ({metadata.size_bytes} bytes)"),
        ("Detected type", identification.detected_type.value),
        ("Identification", f"{identification.description} "
                           f"({identification.confidence} confidence)"),
        ("Extension mismatch", "Yes" if identification.mismatch else "No"),
        ("MIME type", metadata.mime_type),
        ("Scanned at (UTC)", metadata.scanned_at),
        ("MD5", result.hashes.md5),
        ("SHA-256", result.hashes.sha256),
    ]
    table = Table(
        [[Paragraph(f"<b>{name}</b>", body), Paragraph(_safe(value), body)]
         for name, value in rows],
        colWidths=[40 * mm, document.width - 40 * mm],
    )
    table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
        ("BACKGROUND", (0, 0), (0, -1), colors.whitesmoke),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.extend([Paragraph("File information", heading), table])

    story.append(Paragraph("Findings", heading))
    if not result.findings:
        story.append(Paragraph(
            "No indicators were detected by the implemented checks.", body
        ))
    for finding in result.findings:
        story.append(Paragraph(
            f"[{finding.severity.value}] {_safe(finding.title)} "
            f"(+{finding.points} points)",
            subheading,
        ))
        story.append(Paragraph(_safe(finding.description), body))
        story.append(Paragraph(f"Rule: {_safe(finding.rule_id)}", body))
        story.extend(Paragraph(_safe(item), code) for item in finding.evidence)
        if finding.recommendation:
            story.append(Paragraph(f"<i>{_safe(finding.recommendation)}</i>", body))

    story.append(Paragraph("Recommendations", heading))
    story.extend(
        Paragraph(_safe(item), body, bulletText="-") for item in result.recommendations
    )

    story.append(Paragraph("Format-specific details", heading))
    lines = json.dumps(
        result.details, indent=2, ensure_ascii=False, default=str
    ).splitlines()
    story.extend(Paragraph(_safe(line), code) for line in lines[:MAX_DETAIL_LINES])
    if len(lines) > MAX_DETAIL_LINES:
        story.append(Paragraph(
            "Details were shortened. The JSON report contains everything.", body
        ))

    story.extend([Spacer(1, 6 * mm), Paragraph(_safe(DISCLAIMER), body)])
    document.build(story)
    return buffer.getvalue()