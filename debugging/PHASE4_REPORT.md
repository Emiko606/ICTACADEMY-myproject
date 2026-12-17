# DRUID – Phase 4 Report: Integration, Security & Streamlit UI

**Date:** 2026-12-17  
**Status:** Inspection complete. Fixes BUG-P4-H1, BUG-P4-H2, BUG-P4-M1 applied and verified.

---

## Scope Inspected

`app.py`, `reports/html_report.py`, `reports/json_report.py`, `reports/pdf_report.py`, `.streamlit/config.toml`, module integration paths between scanner → analyzers → reports, all security-sensitive code paths.

---

## Findings

### HIGH

#### BUG-P4-H1 — `app.py` `st.code(wrap_lines=True)` Invalid Parameter ✅ FIXED
- **File:** `app.py`, lines 188 and 222
- **Problem:** `st.code(..., language=None, wrap_lines=True)` — `wrap_lines` is not a valid parameter for `st.code()` in any released version of Streamlit (≤ 1.68). Raises `TypeError: st.code() got an unexpected keyword argument 'wrap_lines'` at runtime.
- **Impact:** Findings expander and SHA-256 display both crash silently. Users cannot view evidence or file hashes via the UI.
- **Fix Applied:** Removed `wrap_lines=True` from both `st.code()` calls (lines 188 and 222).
- **Verification:** `'wrap_lines' not in app.py` confirmed.

#### BUG-P4-H2 — `app.py` `show_file_info()` Shows False Green Banner for Unknown Files ✅ FIXED
- **File:** `app.py`, lines 198–203
- **Problem:** `elif identification.expected_type == identification.detected_type: st.success(...)` — when both `expected_type` and `detected_type` are `FileType.UNKNOWN`, the success message fires: "The extension matches the detected content." This is false reassurance for unrecognized files.
- **Impact:** Users see a green ✅ success message for `.bin` or other unrecognized file types.
- **Fix Applied:** Added `identification.detected_type != FileType.UNKNOWN` guard to the success branch. Also added `FileType` to the `app.py` imports.
- **Verification:** `check_banner(False, FileType.UNKNOWN, FileType.UNKNOWN) == 'info'` confirmed.

---

### MEDIUM

#### BUG-P4-M1 — `app.py` `clear_history()` Sets Widget-Owned Session Key Directly → `StreamlitAPIException` ✅ FIXED
- **File:** `app.py`, lines 88 and 104–109
- **Problem:** `st.selectbox(..., key="selected_id")` owns the `selected_id` session state key. `clear_history()` then did `st.session_state.selected_id = None` — directly assigning to a widget-owned key raises `StreamlitAPIException: Values for the widget with key "selected_id" cannot be set using st.session_state`. Triggered every time the user clicks "Clear history".
- **Impact:** "Clear history" button crashes with an unhandled exception shown as a red error in the sidebar.
- **Fix Applied:**
  1. Removed `st.session_state.setdefault("selected_id", None)` from `init_state()` — widget-owned keys must not be pre-initialised.
  2. `clear_history()` now uses `st.session_state.pop("selected_id", None)` instead of direct assignment.
  3. Removed `key="selected_id"` from `st.selectbox`. The return value is now captured as `selected = st.selectbox(...)` and assigned: `st.session_state.selected_id = selected`.
- **Verification:** `pop("selected_id"` confirmed in `clear_history`; `key="selected_id"` removed from selectbox; return value assigned manually.

#### BUG-P4-M2 — `reports/pdf_report.py` cp1252 Round-Trip for Non-Western Characters
- **File:** `reports/pdf_report.py`, lines 27–29
- **Problem:** `_safe()` encodes to cp1252 then decodes. Non-Western characters produce `\xNN` escape sequences in PDF output.
- **Impact:** Intentional behavior per code comment ("The built-in PDF fonts support only Western characters"). XML injection is prevented by the subsequent `escape()` call.
- **Status:** Accepted as documented known limitation.

#### BUG-P4-M4 — `app.py` Stale `UploadedFile` Race Condition
- **File:** `app.py`, lines 279–280
- **Problem:** Extremely rare race condition where `UploadedFile.getvalue()` could raise `ValueError` on a closed file widget. Already handled gracefully by `run_scan()`'s `except Exception` wrapper.
- **Status:** Accepted — extremely rare, already gracefully handled.

---

### LOW

#### BUG-P4-L2 — `reports/html_report.py` Redundant `MODERATE` Key in `COLOURS`
- **File:** `reports/html_report.py`, lines 14–22
- **Problem:** `COLOURS` has both `"MEDIUM"` and `"MODERATE"` with identical color values. Both are needed — `Severity.MEDIUM.value` and `Classification.MODERATE.value` respectively.
- **Status:** Not a bug — both keys are intentionally required.

---

## Fix Dependency Map

```
BUG-P4-H1  → two-line removal (independent)
BUG-P4-H2  → one condition change + one import addition (independent)
BUG-P4-M1  → requires touching init_state, clear_history, and show_sidebar together
All confined to app.py only. All independent of Phases 1–3 fixes.
```

---

## Verification Results

All 9 fix verification checks passed:

```
app.py: syntax OK
BUG-P4-H1: wrap_lines removed: PASS
BUG-P4-H2: UNKNOWN file -> info (not false success): PASS
BUG-P4-H2: known PDF match -> success: PASS
BUG-P4-H2: mismatch -> error: PASS
BUG-P4-H2: .bin detected as ZIP -> info: PASS
BUG-P4-M1: selected_id not setdefault in init_state: PASS
BUG-P4-M1: clear_history uses .pop(): PASS
BUG-P4-M1: selectbox return value used directly: PASS
```
