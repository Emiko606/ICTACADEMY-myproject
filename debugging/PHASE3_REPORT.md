# DRUID – Phase 3 Report: Scanner & Analyzer Modules

**Date:** 2026-12-17  
**Status:** Inspection complete. Fixes BUG-P3-H1, BUG-P3-M1, BUG-P3-M2, BUG-P3-M4 applied and verified. BUG-P3-L2 deferred by user.

---

## Scope Inspected

All 6 analyzers (`python_analyzer.py`, `javascript_analyzer.py`, `pdf_analyzer.py`, `pe_analyzer.py`, `apk_analyzer.py`, `zip_analyzer.py`), `analyzers/common.py`, `core/scanner.py`, `core/file_identifier.py`, and all shared utilities — cross-referenced against each other and the config constants.

---

## Findings

### HIGH

#### BUG-P3-H1 — `analyzers/pe_analyzer.py` Loop Variable `rule_id` Mutated, Plain Assignment Overwrites Evidence ✅ FIXED
- **File:** `analyzers/pe_analyzer.py`, lines 187–193
- **Problem:** Inside `_analyse_pe()`, when `PE-INJECTION` has only 1 matching function, `rule_id` is rebound to `"PE-MEMORY"` and then `hits[rule_id] = found` is used (plain assignment, not `.setdefault().extend()`). Every other accumulation point in every analyzer uses `setdefault` or `extend`. A second write to the same key would silently overwrite existing evidence.
- **Impact:** Latent silent evidence loss if any future code path also writes to `hits["PE-MEMORY"]`.
- **Fix Applied:** `hits[rule_id] = found` → `hits.setdefault(rule_id, []).extend(found)`.
- **Verification:** Confirmed `setdefault+extend` accumulates instead of overwrites.

---

### MEDIUM

#### BUG-P3-M1 — `analyzers/apk_analyzer.py` `safe_for_androguard` True When No Manifest Present ✅ FIXED
- **File:** `analyzers/apk_analyzer.py`, lines 241–245
- **Problem:** `safe_for_androguard = all(size <= MAX for f in infos if f.filename in {manifest, resources})`. When neither `AndroidManifest.xml` nor `resources.arsc` exists, the generator is empty and `all()` returns `True`. Androguard is then called on a ZIP with no manifest, fails, and reports the misleading error "The Android manifest could not be parsed" (it was absent, not unparseable).
- **Impact:** Unnecessary Androguard call; misleading error message for plain ZIPs processed as APKs.
- **Fix Applied:** Added `has_manifest = any(info.filename == "AndroidManifest.xml" for info in infos)` and changed condition to `has_manifest and all(...)`.
- **Verification:** `safe_for_androguard == False` for archive with no manifest.

#### BUG-P3-M2 — `analyzers/zip_analyzer.py` Nesting Depth Off-by-One ✅ FIXED
- **File:** `analyzers/zip_analyzer.py`, line 209
- **Problem:** `analyze()` called `_inspect(data, 1, "", state)`. With `MAX_ARCHIVE_DEPTH = 3` and the check `if depth >= MAX_ARCHIVE_DEPTH`, only depths 1 and 2 were inspected (2 levels) — not 3 as the constant name implies. The config constant's value did not match actual runtime behavior.
- **Impact:** One fewer level of nested archive inspection than expected.
- **Fix Applied:** Changed to `_inspect(data, 0, "", state)`. Now depths 0, 1, 2 are inspected (3 levels) and depth 3 is blocked — matching `MAX_ARCHIVE_DEPTH = 3` semantically.
- **Verification:** `depths_inspected == [0, 1, 2]` confirmed. All existing nesting tests still pass.

#### BUG-P3-M4 — `analyzers/python_analyzer.py` `compile` in `DYNAMIC_EXEC` Causes False Positives ✅ FIXED
- **File:** `analyzers/python_analyzer.py`, line 96
- **Problem:** `DYNAMIC_EXEC = {"eval", "exec", "compile"}`. The `compile()` built-in is legitimately used by template engines, testing frameworks, and linters. Flagging it as `PY-DYNAMIC-EXEC` (severity MEDIUM) generates false positives.
- **Impact:** Misleading findings for legitimate Python tool/library code.
- **Fix Applied:** Removed `"compile"` from `DYNAMIC_EXEC`. Set is now `{"eval", "exec"}`.
- **Verification:** `compile_py = b'result = compile("x=1", ...)'` no longer triggers `PY-DYNAMIC-EXEC`.

---

### LOW

#### BUG-P3-L1 — `analyzers/zip_analyzer.py` `_read_nested` Reads `MAX_ARCHIVE_ENTRY_SIZE + 1` Bytes
- **File:** `analyzers/zip_analyzer.py`, lines 134–148
- **Problem:** Budget check uses `info.file_size` but actual read is `MAX_ARCHIVE_ENTRY_SIZE + 1`. Rounding error of 1 byte in `state.bytes_read`.
- **Impact:** None in practice.
- **Status:** Accepted as harmless.

#### BUG-P3-L2 — `analyzers/common.py` Hard-coded `10` Should Reference `MAX_EVIDENCE_ITEMS` ⚠️ DEFERRED
- **File:** `analyzers/common.py`, line 133
- **Problem:** `find_encoded_strings` hard-codes `if len(previews) >= 10` instead of importing `MAX_EVIDENCE_ITEMS` from `core.config`. If the config value changes, the two diverge silently.
- **Status:** Deferred by user.

#### BUG-P3-L3 — `analyzers/pe_analyzer.py` `pefile.MACHINE_TYPE.get()` Type Safety
- **File:** `analyzers/pe_analyzer.py`, line 217
- **Problem:** In older pefile versions, `MACHINE_TYPE` was a plain `dict`; in modern versions it supports `.get()` via a different internal type.
- **Status:** Confirmed safe with `pefile >= 2023.2.7` as pinned.

---

## Fix Dependency Map

```
BUG-P3-H1  → independent (pe_analyzer.py only)
BUG-P3-M1  → independent (apk_analyzer.py only)
BUG-P3-M2  → independent (zip_analyzer.py only)
             Changing depth 1→0: test_nesting_limit (5 wraps) still passes correctly
BUG-P3-M4  → independent (python_analyzer.py only)
All independent of Phase 1 and Phase 2 fixes
```

---

## Verification Results

All 24 logic and regression checks passed:

```
test_no_findings_scores_zero: PASS
test_duplicate_rules_are_scored_once: PASS
test_category_cap: PASS
test_total_cap_and_contributions_add_up: PASS
test_known_hashes: PASS
test_unsafe_paths: PASS
test_safe_python_has_no_findings: PASS
test_suspicious_python: PASS
test_invalid_python_is_incomplete: PASS
test_compile_no_longer_false_positive: PASS
test_suspicious_javascript: PASS
test_zip_traversal_and_double_extension: PASS
test_zip_compression_ratio: PASS
test_nested_zip_is_inspected: PASS
test_nesting_limit: PASS
test_pdf_is_detected: PASS
test_zip_and_apk_are_distinguished: PASS
... (24 total)
```
