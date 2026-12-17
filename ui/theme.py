"""Visual theme: palette, stylesheet and background effects.

Everything here is static. No scan data is ever placed in this HTML, and
nothing is downloaded, so the theme works offline.
"""

import random
from urllib.parse import quote

import streamlit as st

COLOURS = {
    "background": "#020A05",
    "surface": "#08150D",
    "phosphor": "#39FF88",
    "emerald": "#00A86B",
    "cyan": "#36D6E7",
    "blue": "#527BFF",
    "amber": "#FFBF47",
    "coral": "#FF5252",
    "ivory": "#E2EBDD",
    "sage": "#91A897",
}

# Used for both severity levels and risk classifications
LEVEL_COLOURS = {
    "INFO": COLOURS["blue"],
    "LOW": COLOURS["emerald"],
    "GUARDED": COLOURS["cyan"],
    "MEDIUM": COLOURS["amber"],
    "MODERATE": COLOURS["amber"],
    "HIGH": "#FF8A4C",
    "CRITICAL": COLOURS["coral"],
}

SANS_FONT = "'Segoe UI Variable', 'Segoe UI', system-ui, sans-serif"
MONO_FONT = "'Cascadia Code', Consolas, 'SFMono-Regular', monospace"

RAIN_COLUMNS = 24


def _botanical_svg() -> str:
    """Return a branching digital tree with roots as a CSS data URI."""
    svg = (
        "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 300 420' fill='none'>"
        "<g stroke='#39FF88' stroke-width='1.5'>"
        "<path d='M150 300V150M150 240L95 190V140M95 190L55 170V120"
        "M150 210L210 160V100M210 160L250 140V90M150 150L120 110V60"
        "M150 150L180 105V40'/>"
        "<path stroke='#00A86B' d='M150 300L100 345V400M150 300L205 340V390"
        "M150 300V415M100 345L55 365M205 340L255 370'/>"
        "</g><g fill='#36D6E7'>"
        "<circle cx='95' cy='140' r='4'/><circle cx='55' cy='120' r='4'/>"
        "<circle cx='210' cy='100' r='4'/><circle cx='250' cy='90' r='4'/>"
        "<circle cx='120' cy='60' r='4'/><circle cx='180' cy='40' r='4'/>"
        "</g></svg>"
    )
    return f'url("data:image/svg+xml,{quote(svg)}")'


def _background_html() -> str:
    """Build the binary rain, grid, scanlines and trees."""
    generator = random.Random(42)  # Fixed seed: same pattern on every rerun
    columns = []
    for index in range(RAIN_COLUMNS):
        digits = "<br>".join(generator.choice("01") for _ in range(28))
        left = index * 100 / RAIN_COLUMNS
        duration = generator.uniform(16, 34)
        delay = generator.uniform(-30, 0)
        columns.append(
            f'<span class="dr-rain" style="left:{left:.2f}%;'
            f'animation-duration:{duration:.1f}s;animation-delay:{delay:.1f}s">'
            f"{digits}</span>"
        )
    # Kept on one line so Markdown does not treat it as a code block
    return (
        '<div class="dr-bg" aria-hidden="true">'
        + "".join(columns)
        + '<i class="dr-tree dr-tree-right"></i><i class="dr-tree dr-tree-left"></i>'
        + "</div>"
    )


def _stylesheet() -> str:
    """Return the complete CSS for the application."""
    variables = "".join(f"--dr-{name}:{value};" for name, value in COLOURS.items())
    return f"""<style>
:root {{ {variables} --dr-sans:{SANS_FONT}; --dr-mono:{MONO_FONT}; }}

.stApp {{
  background-color: var(--dr-background);
  background-image:
    linear-gradient(rgba(57,255,136,.035) 1px, transparent 1px),
    linear-gradient(90deg, rgba(57,255,136,.035) 1px, transparent 1px);
  background-size: 36px 36px;
  color: var(--dr-ivory);
  font-family: var(--dr-sans);
}}
[data-testid="stHeader"] {{ background: transparent; }}
[data-testid="stMainBlockContainer"] {{ max-width: 1180px; padding-top: 3rem; }}
h1, h2, h3 {{ font-family: var(--dr-sans); letter-spacing: -.01em; }}
h1 {{ font-size: clamp(1.6rem, 4vw, 2.3rem) !important; }}
code, pre {{ font-family: var(--dr-mono) !important; }}

/* Background effects: never block clicks */
[data-testid="stElementContainer"]:has(.dr-bg) {{ position: absolute; height: 0; }}
.dr-bg {{ position: fixed; inset: 0; overflow: hidden; pointer-events: none; z-index: 0; }}
.dr-bg::after {{
  content: ""; position: absolute; inset: 0; opacity: .35;
  background: repeating-linear-gradient(transparent 0 3px, rgba(0,0,0,.25) 3px 4px);
}}
.dr-rain {{
  position: absolute; top: 0; color: var(--dr-phosphor); opacity: .09;
  font: 13px/1.5 var(--dr-mono); text-align: center;
  animation: dr-fall linear infinite;
}}
@keyframes dr-fall {{ from {{ transform: translateY(-100%); }} to {{ transform: translateY(100vh); }} }}
.dr-tree {{
  position: absolute; bottom: 0; width: 300px; height: 420px; opacity: .12;
  background: {_botanical_svg()} no-repeat bottom / contain;
}}
.dr-tree-right {{ right: -40px; }}
.dr-tree-left {{ left: -90px; transform: scaleX(-1); opacity: .07; }}

/* Sidebar and navigation */
[data-testid="stSidebar"] {{
  background: linear-gradient(180deg, #0B1D12, var(--dr-surface));
  border-right: 1px solid rgba(57,255,136,.18);
}}
[data-testid="stSidebar"] div[role="radiogroup"] label {{
  width: 100%; padding: .5rem .7rem; border-radius: 8px;
  border: 1px solid transparent; transition: background .2s, border-color .2s;
}}
[data-testid="stSidebar"] div[role="radiogroup"] label:hover {{
  background: rgba(54,214,231,.08);
}}
[data-testid="stSidebar"] div[role="radiogroup"] label:has(input:checked) {{
  background: rgba(57,255,136,.12); border-color: var(--dr-emerald);
  box-shadow: inset 3px 0 0 var(--dr-phosphor);
}}

/* Upload area */
[data-testid="stFileUploaderDropzone"] {{
  min-height: 160px; background: rgba(8,21,13,.85);
  border: 1.5px dashed var(--dr-cyan); border-radius: 14px;
  transition: box-shadow .2s, border-color .2s;
}}
[data-testid="stFileUploaderDropzone"]:hover {{
  border-color: var(--dr-phosphor); box-shadow: 0 0 22px rgba(57,255,136,.18);
}}

/* Buttons */
.stButton button, .stDownloadButton button {{
  width: 100%; border-radius: 8px; border: 1px solid var(--dr-emerald);
  transition: box-shadow .2s, transform .2s;
}}
.stButton button:hover, .stDownloadButton button:hover {{
  box-shadow: 0 0 16px rgba(57,255,136,.3); transform: translateY(-1px);
}}

/* Panels */
[data-testid="stExpander"] details, [data-testid="stMetric"] {{
  background: rgba(8,21,13,.9); border: 1px solid rgba(54,214,231,.2);
  border-radius: 10px;
}}
[data-testid="stMetric"] {{ padding: .7rem 1rem; }}

/* Custom components */
.dr-brand {{ display: flex; align-items: center; gap: .7rem; margin-bottom: 1rem; }}
.dr-logo {{
  display: grid; place-items: center; width: 42px; height: 42px;
  border: 1px solid var(--dr-phosphor); border-radius: 50% 8px;
  box-shadow: 0 0 14px rgba(57,255,136,.3); font-size: 1.3rem;
}}
.dr-name {{ font: 700 1.3rem var(--dr-mono); letter-spacing: .2em; color: var(--dr-phosphor); }}
.dr-sub, .dr-label {{ color: var(--dr-sage); font-size: .78rem; }}
.dr-grid {{
  display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: .75rem; margin-bottom: 1rem;
}}
.dr-card {{
  background: rgba(8,21,13,.92); border: 1px solid rgba(57,255,136,.18);
  border-top: 3px solid var(--accent, var(--dr-emerald));
  border-radius: 10px; padding: .8rem 1rem; overflow-wrap: anywhere;
}}
.dr-value {{ font: 700 1.6rem var(--dr-mono); color: var(--accent, var(--dr-ivory)); }}
.dr-badge {{
  display: inline-block; padding: .1rem .55rem; border-radius: 99px;
  border: 1px solid var(--accent); color: var(--accent);
  font: 700 .75rem var(--dr-mono);
}}
.dr-chips {{ display: flex; flex-wrap: wrap; gap: .4rem; margin: .5rem 0 1rem; }}
.dr-chip {{
  padding: .15rem .6rem; border: 1px solid rgba(54,214,231,.4);
  border-radius: 6px; color: var(--dr-cyan); font: .8rem var(--dr-mono);
}}
.dr-status {{ font-size: .82rem; color: var(--dr-sage); }}
.dr-status b {{ color: var(--dr-phosphor); }}

@media (max-width: 640px) {{
  .dr-tree, .dr-rain:nth-child(even) {{ display: none; }}
}}
@media (prefers-reduced-motion: reduce) {{
  .dr-rain {{ display: none; }}
  * {{ transition: none !important; }}
}}
</style>"""


def apply_theme() -> None:
    """Add the stylesheet and background. Call once on every rerun."""
    st.markdown(_stylesheet(), unsafe_allow_html=True)
    st.markdown(_background_html(), unsafe_allow_html=True)