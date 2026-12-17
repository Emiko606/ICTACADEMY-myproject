"""DRUID Streamlit dashboard.

Run with:  streamlit run app.py

This module handles navigation and session history. Layouts live in ui/.
"""

import streamlit as st

from core.config import APP_TITLE, DISCLAIMER
from core.models import ScanResult
from core.scanner import ANALYZERS, scan_file
from reports.html_report import generate_html_report
from reports.json_report import generate_json_report
from reports.pdf_report import generate_pdf_report
from ui import components, views
from ui.theme import apply_theme
from utils.helpers import get_logger
from utils.validators import ValidationError

logger = get_logger("app")

MAX_HISTORY = 20
HISTORY_KEY = "history_choice"  # Key of the sidebar dropdown
PENDING_KEY = "pending_scan_id"  # Scan to select on the next rerun

# label: (generator, file extension, MIME type)
REPORT_TYPES = {
    "PDF": (generate_pdf_report, "pdf", "application/pdf"),
    "HTML": (generate_html_report, "html", "text/html"),
    "JSON": (generate_json_report, "json", "application/json"),
}


def init_state() -> None:
    """Create the session variables on first run."""
    st.session_state.setdefault("history", {})  # scan number -> record
    st.session_state.setdefault("next_id", 1)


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
    """Scan a file, store the result and refresh the page."""
    try:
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
    # The dropdown already exists in this run, so select the scan on the next one
    st.session_state[PENDING_KEY] = scan_id
    st.rerun()


def clear_history() -> None:
    """Remove all results from this session."""
    st.session_state.history = {}
    st.session_state.pop(HISTORY_KEY, None)


def show_sidebar() -> tuple[str, int | None]:
    """Draw the sidebar and return the chosen view and scan number."""
    history = st.session_state.history
    pending = st.session_state.pop(PENDING_KEY, None)
    if pending is not None:
        st.session_state[HISTORY_KEY] = pending

    selected = None
    with st.sidebar:
        components.brand()
        page = st.radio(
            "Navigation", views.PAGES, key=views.NAV_KEY, label_visibility="collapsed"
        )
        st.divider()

        if history:
            def label(scan_id: int) -> str:
                result = history[scan_id]["result"]
                return f"#{scan_id} {result.metadata.filename} ({result.score}/100)"

            selected = st.selectbox(
                "Scan history",
                options=list(reversed(history)),
                format_func=label,
                key=HISTORY_KEY,
            )
            st.button("Clear history", on_click=clear_history)
        else:
            st.caption("No files scanned in this session.")

        st.divider()
        components.system_status(len(set(ANALYZERS.values())), len(history))

    return page, selected


def main() -> None:
    """Draw the application."""
    st.set_page_config(page_title="DRUID Scanner", page_icon="🌿", layout="wide")
    init_state()
    apply_theme()
    page, scan_id = show_sidebar()

    st.title(APP_TITLE)
    st.caption(DISCLAIMER)

    record = st.session_state.history.get(scan_id)
    if page == views.DASHBOARD:
        views.render_dashboard(st.session_state.history)
    elif page == views.SCANNER:
        views.render_scanner(run_scan, lambda: record)
    elif page == views.RESULTS:
        views.render_results(record)
    else:
        views.render_reports(record, scan_id, REPORT_TYPES)


if __name__ == "__main__":
    main()