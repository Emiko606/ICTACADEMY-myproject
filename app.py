"""DRUID Streamlit dashboard.

Run with:  streamlit run app.py

Text taken from scanned files is shown only with widgets that do not
interpret Markdown or HTML (st.text, st.code, st.json and st.dataframe).
"""

from typing import Any

import plotly.graph_objects as go
import streamlit as st

from core.config import APP_TITLE, CLASSIFICATION_THRESHOLDS, DISCLAIMER, MAX_FILE_SIZE
from core.models import FileType, ScanResult, Severity
from core.scanner import scan_file
from reports.html_report import generate_html_report
from reports.json_report import generate_json_report
from reports.pdf_report import generate_pdf_report
from utils.helpers import format_size, get_logger, report_filename
from utils.validators import ValidationError

logger = get_logger("app")

MAX_HISTORY = 20

# label: (generator, file extension, MIME type)
REPORT_TYPES = {
    "PDF": (generate_pdf_report, "pdf", "application/pdf"),
    "HTML": (generate_html_report, "html", "text/html"),
    "JSON": (generate_json_report, "json", "application/json"),
}

SEVERITY_COLOURS = {
    "INFO": "#8292a6",
    "LOW": "#43a047",
    "MEDIUM": "#f9a825",
    "HIGH": "#ef6c00",
    "CRITICAL": "#c62828",
}


def init_state() -> None:
    """Create the session variables on first run."""
    st.session_state.setdefault("history", {})  # scan number -> record
    st.session_state.setdefault("next_id", 1)
    # NOTE: selected_id is NOT initialised here because the selectbox widget
    # owns this key; direct assignment conflicts with Streamlit's widget state.


def build_reports(result: ScanResult) -> dict[str, bytes]:
    """Generate all reports once, so downloads do not need a new scan."""
    reports = {}
    for label, (generator, _, _) in REPORT_TYPES.items():
        try:
            reports[label] = generator(result)
        except Exception as error:  # One failed report must not hide the others
            logger.error("%s report failed: %s", label, type(error).__name__)
    return reports


def run_scan(data: bytes, filename: str) -> None:
    """Scan a file and store the result in the session history."""
    try:
        with st.spinner("Scanning..."):
            result = scan_file(data, filename)
            record = {"result": result, "reports": build_reports(result)}
    except ValidationError as error:
        st.error(str(error))
        return
    except Exception as error:
        logger.error("Scan failed: %s", type(error).__name__)
        st.error("The file could not be scanned because of an unexpected error.")
        return

    scan_id = st.session_state.next_id
    history = st.session_state.history
    history[scan_id] = record
    while len(history) > MAX_HISTORY:
        del history[next(iter(history))]

    st.session_state.next_id = scan_id + 1
    st.session_state.selected_id = scan_id


def clear_history() -> None:
    """Remove all results from this session."""
    st.session_state.history = {}
    # Cannot assign directly to a selectbox-owned key; remove it instead so
    # the widget resets to its first option (or no option) on next render.
    st.session_state.pop("selected_id", None)


def show_sidebar() -> None:
    """Show the scan history."""
    history = st.session_state.history
    with st.sidebar:
        st.header("Scan history")
        if not history:
            st.caption("No files scanned in this session.")
            return

        def label(scan_id: int) -> str:
            result = history[scan_id]["result"]
            return f"#{scan_id} {result.metadata.filename} ({result.score}/100)"

        selected = st.selectbox(
            "Previous scans",
            options=list(reversed(history)),
            format_func=label,
        )
        st.session_state.selected_id = selected
        st.button("Clear history", on_click=clear_history)


def risk_gauge(score: int) -> go.Figure:
    """Build a gauge chart for the risk score."""
    band_colours = ["#ffcdd2", "#ffe0b2", "#fff9c4", "#bbdefb", "#c8e6c9"]
    steps = []
    upper = 100
    for (minimum, _), colour in zip(CLASSIFICATION_THRESHOLDS, band_colours):
        steps.append({"range": [minimum, upper], "color": colour})
        upper = minimum

    figure = go.Figure(go.Indicator(
        mode="gauge+number",
        value=score,
        number={"suffix": " / 100"},
        gauge={
            "axis": {"range": [0, 100]},
            "bar": {"color": "#263238"},
            "steps": steps,
        },
    ))
    figure.update_layout(height=260, margin={"l": 30, "r": 30, "t": 30, "b": 10})
    return figure


def severity_chart(counts: dict[str, int]) -> go.Figure:
    """Build a bar chart of findings per severity."""
    figure = go.Figure(go.Bar(
        x=list(counts),
        y=list(counts.values()),
        marker_color=[SEVERITY_COLOURS[name] for name in counts],
    ))
    figure.update_layout(
        height=260,
        margin={"l": 10, "r": 10, "t": 30, "b": 10},
        yaxis={"title": "Findings", "rangemode": "tozero", "tickformat": "d"},
    )
    return figure


def show_overview(result: ScanResult) -> None:
    """Show the score, charts and recommendations."""
    first, second, third = st.columns(3)
    first.metric("Risk score", f"{result.score}/100")
    second.metric("Classification", result.classification.value)
    third.metric("Detected type", result.identification.detected_type.value)

    if result.incomplete:
        st.warning("Analysis incomplete. A low score does not mean the file is safe.")
    for error in result.errors:
        st.text(f"Note: {error}")

    left, right = st.columns(2)
    left.plotly_chart(risk_gauge(result.score))
    right.plotly_chart(severity_chart(result.severity_counts()))

    st.subheader("Recommendations")
    for item in result.recommendations:
        st.text(f"- {item}")


def show_findings(result: ScanResult) -> None:
    """List findings grouped by severity."""
    if not result.findings:
        st.info("No indicators were detected by the implemented checks.")
        return

    for severity in reversed(Severity):
        group = [item for item in result.findings if item.severity == severity]
        if not group:
            continue
        st.subheader(f"{severity.value} ({len(group)})")
        for finding in group:
            with st.expander(f"{finding.title} (+{finding.points} points)"):
                st.text(finding.description)
                st.caption(f"Rule: {finding.rule_id} | Category: {finding.category}")
                if finding.evidence:
                    st.code("\n".join(finding.evidence), language=None)
                if finding.recommendation:
                    st.text(f"Recommendation: {finding.recommendation}")


def show_file_info(result: ScanResult) -> None:
    """Show metadata, hashes and type validation."""
    metadata = result.metadata
    identification = result.identification

    if identification.mismatch:
        st.error("The extension does not match the file's content.")
    elif (
        identification.detected_type != FileType.UNKNOWN
        and identification.expected_type == identification.detected_type
    ):
        st.success("The extension matches the detected content.")
    else:
        st.info("The extension is not one of the supported types.")

    rows: list[tuple[str, Any]] = [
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
    st.code(result.hashes.sha256, language=None)


def show_details(result: ScanResult) -> None:
    """Show the information collected by the format-specific analyzer."""
    if not result.details:
        st.info("No format-specific details are available.")
        return

    simple = {}
    for key, value in result.details.items():
        is_table = (
            isinstance(value, list) and value
            and all(isinstance(item, dict) for item in value)
        )
        if is_table:
            st.text(key.replace("_", " ").title())
            st.dataframe(value, hide_index=True)
        else:
            simple[key] = value

    if simple:
        st.json(simple)


def show_reports(record: dict[str, Any], scan_id: int) -> None:
    """Show a download button for each report format."""
    result: ScanResult = record["result"]
    columns = st.columns(len(REPORT_TYPES))

    for column, (label, (_, extension, mime)) in zip(columns, REPORT_TYPES.items()):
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


def main() -> None:
    """Draw the dashboard."""
    st.set_page_config(page_title="DRUID Scanner", page_icon="🛡️", layout="wide")
    init_state()

    st.title(APP_TITLE)
    st.caption(DISCLAIMER)

    uploaded = st.file_uploader(
        f"Upload a file (maximum {format_size(MAX_FILE_SIZE)}): "
        "APK, PDF, ZIP, EXE, DLL, PY or JS"
    )
    # No type filter, so that mismatched and renamed files can be examined
    if st.button("Scan file", type="primary", disabled=uploaded is None):
        run_scan(uploaded.getvalue(), uploaded.name)

    show_sidebar()

    scan_id = st.session_state.selected_id
    record = st.session_state.history.get(scan_id)
    if record is None:
        st.info("Upload a file and press Scan file to see the results.")
        return

    result: ScanResult = record["result"]
    st.divider()
    st.text(f"Results for: {result.metadata.filename}")

    overview, findings, info, details = st.tabs(
        ["Overview", "Findings", "File information", "Format analysis"]
    )
    with overview:
        show_overview(result)
    with findings:
        show_findings(result)
    with info:
        show_file_info(result)
    with details:
        show_details(result)

    st.subheader("Reports")
    show_reports(record, scan_id)


if __name__ == "__main__":
    main()