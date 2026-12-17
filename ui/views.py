"""The four dashboard views. They only display existing scan results."""

from collections.abc import Callable
from typing import Any

import plotly.graph_objects as go
import streamlit as st

from core.config import CLASSIFICATION_THRESHOLDS, MAX_FILE_SIZE
from core.models import Classification, ScanResult, Severity
from core.scanner import ANALYZERS
from ui import components
from ui.theme import COLOURS, LEVEL_COLOURS
from utils.helpers import format_size, report_filename

NAV_KEY = "nav"
DASHBOARD = "◈ Dashboard"
SCANNER = "⌖ File Scanner"
RESULTS = "⌬ Analysis Results"
REPORTS = "▤ Reports"
PAGES = [DASHBOARD, SCANNER, RESULTS, REPORTS]

SUPPORTED_FORMATS = ["APK", "PDF", "ZIP", "EXE", "DLL", "PY", "JS"]


def _go_to(page: str) -> None:
    """Button callback that changes the active view."""
    st.session_state[NAV_KEY] = page


def _empty_state() -> None:
    """Shown when there is no result to display."""
    st.info("No scan result yet. Scan a file to see it here.")
    st.button("Open File Scanner", on_click=_go_to, args=(SCANNER,))


def _bar_chart(counts: dict[str, int], title: str) -> go.Figure:
    """Build a colour-coded bar chart of counts per level."""
    figure = go.Figure(go.Bar(
        x=list(counts),
        y=list(counts.values()),
        marker_color=[LEVEL_COLOURS[name] for name in counts],
    ))
    figure.update_layout(yaxis={"title": title, "rangemode": "tozero", "tickformat": "d"})
    return figure


def _risk_gauge(score: int) -> go.Figure:
    """Build a gauge chart for the risk score."""
    steps = []
    upper = 100
    for minimum, classification in CLASSIFICATION_THRESHOLDS:
        steps.append({"range": [minimum, upper], "color": LEVEL_COLOURS[classification.value]})
        upper = minimum

    return go.Figure(go.Indicator(
        mode="gauge+number",
        value=score,
        number={"suffix": " / 100"},
        gauge={
            "axis": {"range": [0, 100]},
            "bar": {"color": COLOURS["ivory"], "thickness": 0.3},
            "bgcolor": COLOURS["surface"],
            "steps": steps,
        },
    ))


def render_dashboard(history: dict[int, dict[str, Any]]) -> None:
    """Show statistics calculated from this session's real scans."""
    st.header("Dashboard")

    if not history:
        st.info("No files scanned in this session, so there are no statistics yet.")
        st.button("Scan your first file", type="primary", on_click=_go_to, args=(SCANNER,))
    else:
        results = [history[scan_id]["result"] for scan_id in reversed(history)]
        average = sum(item.score for item in results) / len(results)
        components.cards([
            ("Scans in history", str(len(results)), COLOURS["cyan"]),
            ("Average score", f"{average:.0f}", COLOURS["blue"]),
            ("Highest score", str(max(item.score for item in results)), COLOURS["amber"]),
            ("Incomplete scans", str(sum(item.incomplete for item in results)), COLOURS["sage"]),
        ])

        st.subheader("Risk distribution")
        counts = {level.value: 0 for level in Classification}
        for item in results:
            counts[item.classification.value] += 1
        components.show_chart(_bar_chart(counts, "Files"), "distribution")

        st.subheader("Recent scan activity")
        st.dataframe(
            [
                {
                    "File": item.metadata.filename,
                    "Type": item.identification.detected_type.value,
                    "Score": item.score,
                    "Risk": item.classification.value,
                    "Scanned (UTC)": item.metadata.scanned_at,
                }
                for item in results
            ],
            hide_index=True,
        )

    st.subheader("Analyzers loaded")
    components.chips([f"✓ {file_type.value}" for file_type in ANALYZERS])


def render_scanner(
    on_scan: Callable[[bytes, str], None], history_record: Callable[[], dict | None]
) -> None:
    """Show the upload area and a summary of the selected result."""
    st.header("File Scanner")
    components.chips(SUPPORTED_FORMATS)

    uploaded = st.file_uploader(
        f"Drag and drop a file (maximum {format_size(MAX_FILE_SIZE)})"
    )
    # No type filter, so that mismatched and renamed files can be examined
    if st.button("Scan file", type="primary", disabled=uploaded is None):
        placeholder = st.empty()
        with placeholder.container():
            components.scanning_animation()
        on_scan(uploaded.getvalue(), uploaded.name)
        placeholder.empty()

    record = history_record()
    if record is None:
        return

    result: ScanResult = record["result"]
    identification = result.identification
    st.subheader("Selected scan")
    st.text(result.metadata.filename)
    components.cards([
        ("Detected type", identification.detected_type.value, COLOURS["cyan"]),
        ("Extension", "Mismatch" if identification.mismatch else "No mismatch",
         COLOURS["coral"] if identification.mismatch else COLOURS["emerald"]),
        ("Risk score", f"{result.score}/100", LEVEL_COLOURS[result.classification.value]),
        ("Analysis", "Incomplete" if result.incomplete else "Complete",
         COLOURS["amber"] if result.incomplete else COLOURS["emerald"]),
    ])
    st.button("View full analysis", on_click=_go_to, args=(RESULTS,))


def _show_overview(result: ScanResult) -> None:
    """Score, charts and recommendations."""
    colour = LEVEL_COLOURS[result.classification.value]
    components.cards([
        ("Risk score", f"{result.score}/100", colour),
        ("Classification", result.classification.value, colour),
        ("Detected type", result.identification.detected_type.value, COLOURS["cyan"]),
    ])
    if result.incomplete:
        st.warning("Analysis incomplete. A low score does not mean the file is safe.")
    for error in result.errors:
        st.text(f"Note: {error}")

    left, right = st.columns(2)
    with left:
        components.show_chart(_risk_gauge(result.score), "gauge")
    with right:
        components.show_chart(_bar_chart(result.severity_counts(), "Findings"), "severity")

    st.subheader("Recommendations")
    for item in result.recommendations:
        st.text(f"- {item}")


def _show_findings(result: ScanResult) -> None:
    """Findings grouped from most to least severe."""
    if not result.findings:
        st.info("No indicators were detected by the implemented checks.")
        return

    for severity in reversed(Severity):
        group = [item for item in result.findings if item.severity == severity]
        if not group:
            continue
        components.badge(severity.value, f" · {len(group)}")
        for finding in group:
            with st.expander(f"{finding.title} (+{finding.points} points)"):
                st.text(finding.description)
                st.caption(f"Rule: {finding.rule_id} | Category: {finding.category}")
                if finding.evidence:
                    st.code("\n".join(finding.evidence), language=None, wrap_lines=True)
                if finding.recommendation:
                    st.text(f"Recommendation: {finding.recommendation}")


def _show_file_info(result: ScanResult) -> None:
    """Metadata, hashes and type validation."""
    metadata = result.metadata
    identification = result.identification

    if identification.mismatch:
        st.error("The extension does not match the file's content.")
    elif identification.expected_type == identification.detected_type:
        st.success("The extension matches the detected content.")
    else:
        st.info("The extension is not one of the supported types.")

    rows = [
        ("File name", metadata.filename),
        ("Size", f"{metadata.size_human} ({metadata.size_bytes} bytes)"),
        ("Extension", metadata.extension or "(none)"),
        ("Detected type", identification.detected_type.value),
        ("Identification", identification.description),
        ("Confidence", identification.confidence),
        ("MIME type", metadata.mime_type),
        ("Scanned at (UTC)", metadata.scanned_at),
    ]
    st.dataframe(
        [{"Property": name, "Value": str(value)} for name, value in rows],
        hide_index=True,
    )
    st.text("MD5")
    st.code(result.hashes.md5, language=None)
    st.text("SHA-256")
    st.code(result.hashes.sha256, language=None, wrap_lines=True)


def _show_details(result: ScanResult) -> None:
    """Information collected by the format-specific analyzer."""
    if not result.details:
        st.info("No format-specific details are available.")
        return

    simple = {}
    for key, value in result.details.items():
        if isinstance(value, list) and value and all(isinstance(v, dict) for v in value):
            st.text(key.replace("_", " ").title())
            st.dataframe(value, hide_index=True)
        else:
            simple[key] = value
    if simple:
        with st.expander("Technical details", expanded=True):
            st.json(simple)


def render_results(record: dict[str, Any] | None) -> None:
    """Show the forensic findings for the selected scan."""
    st.header("Analysis Results")
    if record is None:
        _empty_state()
        return

    result: ScanResult = record["result"]
    st.text(result.metadata.filename)
    tabs = st.tabs(["Overview", "Findings", "File information", "Format analysis"])
    views = (_show_overview, _show_findings, _show_file_info, _show_details)
    for tab, view in zip(tabs, views):
        with tab:
            view(result)


def render_reports(
    record: dict[str, Any] | None,
    scan_id: int | None,
    report_types: dict[str, tuple[Any, str, str]],
) -> None:
    """Show download buttons for the selected scan's reports."""
    st.header("Reports")
    if record is None:
        _empty_state()
        return

    result: ScanResult = record["result"]
    st.text(result.metadata.filename)
    components.badge(result.classification.value, f" · {result.score}/100")

    columns = st.columns(len(report_types))
    for column, (label, (_, extension, mime)) in zip(columns, report_types.items()):
        data = record["reports"].get(label)
        if data is None:
            column.error(f"The {label} report could not be generated.")
            continue
        column.download_button(
            f"Download {label} report",
            data=data,
            file_name=report_filename(result.metadata.filename, extension),
            mime=mime,
            key=f"download-{label}-{scan_id}",
        )