# DRUID – Phase 1 Report: Project Structure & Dependencies

**Date:** 2026-12-17  
**Status:** Inspection complete. Fixes BUG-P1-H2 and BUG-P1-L1 applied and verified.

---

## Project Overview

| Property | Value |
|---|---|
| Python | 3.13.5 (venv at `.venv\`) |
| Entry point | `app.py` |
| Packages installed in venv at time of inspection | Only `pip 25.1.1` — nothing else |
| `requirements.txt` location | `documents/ICTACADEMY-myproject/requirements.txt` (non-standard path) |
| Test framework config | `pytest.ini` |
| Test fixtures file | `tests/conftests.py` (wrong name — renamed externally to `conftest.py`) |
| `docs/` directory | Missing at time of inspection |

---

## Findings

### HIGH

#### BUG-P1-H1 — `analyzers/common.py` Truncated (Syntax Error / Broken Import)
- **File:** `analyzers/common.py`, lines 125–130 (EOF)
- **Problem:** `find_encoded_strings()` body missing; file ended mid-`if` statement with `IndentationError`.
- **Impact:** Application could not start. Every import downstream failed.
- **Resolution:** Fixed externally before fix phase. File restored to 135 lines.

#### BUG-P1-H2 — All Required Dependencies Missing from Virtual Environment ✅ FIXED
- **File:** `.venv\Scripts\` / `documents/ICTACADEMY-myproject/requirements.txt`
- **Problem:** `.venv` contained only `pip`. None of the 8 required packages were installed.
- **Impact:** Application could not run. Every `import streamlit`, `import pefile`, etc., failed.
- **Fix Applied:** `pip install -r documents\ICTACADEMY-myproject\requirements.txt`
- **Result:** All packages installed (streamlit 1.68.0, plotly 6.9.0, pypdf 7.4.0, pefile 2024.8.26, reportlab 5.1.3, androguard 4.1.4, loguru 0.8.0, pytest 9.2.0).

#### BUG-P1-H3 — `requirements.txt` in Non-Standard Path ⚠️ DEFERRED
- **File:** `documents/ICTACADEMY-myproject/requirements.txt`
- **Problem:** No `requirements.txt` at project root. Standard tooling (`pip install -r requirements.txt`, CI, Docker) silently installs nothing.
- **Impact:** Any fresh environment setup will break.
- **Status:** Deferred — not approved for fix.

---

### MEDIUM

#### BUG-P1-M1 — `tests/conftests.py` Wrong Filename (pytest Fixtures Never Loaded) ✅ FIXED (External)
- **File:** `tests/conftests.py`
- **Problem:** File named `conftests.py` (extra 's'). pytest only reads `conftest.py`.
- **Impact:** All 5 test files using fixtures failed with `fixture not found`.
- **Resolution:** Renamed externally to `tests/conftest.py`.

#### BUG-P1-M2 — `docs/` Directory Missing ⚠️ DEFERRED
- **File:** `docs/` (did not exist)
- **Problem:** Required documentation directory absent.
- **Status:** Deferred — created as part of documentation migration task.

---

### LOW

#### BUG-P1-L1 — `.streamlit/config.toml` Deprecated `[client]` Key ✅ FIXED
- **File:** `.streamlit/config.toml`, lines 8–10
- **Problem:** `[client] showErrorDetails = "none"` deprecated in Streamlit ≥ 1.30.
- **Fix Applied:** Moved to `[server] hideErrorDetails = true`.

---

## Fix Dependency Map

```
BUG-P1-H2 (install dependencies)   → must be done BEFORE testing anything
BUG-P1-H1 (truncated common.py)    → must be fixed BEFORE any import works
BUG-P1-M1 (rename conftest)        → must be done BEFORE pytest fixtures work
BUG-P1-M2 (create docs/)           → independent
BUG-P1-L1 (streamlit config)       → independent
```
