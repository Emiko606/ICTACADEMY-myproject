"""Small reusable HTML components.

All values are HTML-escaped. Filenames and other text from scanned files
should still be shown with plain-text widgets, not with these helpers.
"""

from html import escape

import plotly.graph_objects as go
import streamlit as st

from ui.theme import COLOURS, LEVEL_COLOURS, MONO_FONT

SCAN_ANIMATION = (
    "<style>.dr-scan{height:8px;border-radius:8px;border:1px solid #00A86B;"
    "background:linear-gradient(90deg,transparent,#39FF88,#36D6E7,transparent);"
    "background-size:45% 100%;background-repeat:no-repeat;"
    "animation:dr-sweep 1.2s linear infinite}"
    "@keyframes dr-sweep{from{background-position:-80% 0}to{background-position:180% 0}}"
    "@media (prefers-reduced-motion:reduce){.dr-scan{animation:none}}</style>"
    '<div class="dr-label">Scanning file…</div><div class="dr-scan"></div>'
)


def _html(markup: str) -> None:
    """Render trusted, pre-escaped HTML."""
    st.markdown(markup, unsafe_allow_html=True)


def brand() -> None:
    """Show the DRUID logo and name."""
    _html(
        '<div class="dr-brand"><div class="dr-logo">🌿</div><div>'
        '<div class="dr-name">DRUID</div>'
        '<div class="dr-sub">Digital forensics laboratory</div></div></div>'
    )


def system_status(analyzer_count: int, scan_count: int) -> None:
    """Show a compact status section."""
    _html(
        '<div class="dr-status">'
        f"<div>Analyzers loaded: <b>{int(analyzer_count)}</b></div>"
        f"<div>Scans in history: <b>{int(scan_count)}</b></div>"
        "<div>Analysis: <b>static, local</b></div></div>"
    )


def cards(items: list[tuple[str, str, str]]) -> None:
    """Show a responsive grid of (label, value, colour) cards."""
    body = "".join(
        f'<div class="dr-card" style="--accent:{escape(colour)}">'
        f'<div class="dr-label">{escape(label)}</div>'
        f'<div class="dr-value">{escape(value)}</div></div>'
        for label, value, colour in items
    )
    _html(f'<div class="dr-grid">{body}</div>')


def badge(level: str, suffix: str = "") -> None:
    """Show a coloured severity or classification label."""
    colour = LEVEL_COLOURS.get(level, COLOURS["sage"])
    _html(
        f'<span class="dr-badge" style="--accent:{colour}">'
        f"{escape(level)}{escape(suffix)}</span>"
    )


def chips(labels: list[str]) -> None:
    """Show a row of small technical labels."""
    body = "".join(f'<span class="dr-chip">{escape(item)}</span>' for item in labels)
    _html(f'<div class="dr-chips">{body}</div>')


def scanning_animation() -> None:
    """Show an indeterminate scanning bar (no invented percentages)."""
    _html(SCAN_ANIMATION)


def show_chart(figure: go.Figure, key: str) -> None:
    """Apply the dark style to a Plotly figure and display it."""
    figure.update_layout(
        height=260,
        margin={"l": 30, "r": 30, "t": 30, "b": 10},
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": COLOURS["ivory"], "family": MONO_FONT},
    )
    figure.update_yaxes(gridcolor="rgba(145,168,151,0.2)")
    st.plotly_chart(figure, theme=None, key=key)