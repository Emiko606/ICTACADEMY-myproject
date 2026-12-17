# DRUID – Phase 2 Report: Core Logic & Data Models

**Date:** 2026-12-17  
**Status:** Inspection complete. Fixes BUG-P2-H1, BUG-P2-M1, BUG-P2-M4 applied and verified.

---

## Scope Inspected

| File | Lines |
|---|---|
| `core/models.py` | 130 |
| `core/config.py` | 92 |
| `core/scanner.py` | 123 |
| `core/hashing.py` | 24 |
| `core/metadata.py` | 34 |
| `core/file_identifier.py` | 172 |
| `core/risk_engine.py` | 111 |
| `utils/helpers.py` | 72 |
| `utils/validators.py` | 85 |
| `analyzers/python_analyzer.py` | 289 |
| `analyzers/common.py` | 135 |

---

## Findings

### HIGH

#### BUG-P2-H1 — `core/risk_engine.py` Directly Mutates Input `Finding` Objects ✅ FIXED
- **File:** `core/risk_engine.py`, lines 95–103
- **Problem:** `assess_risk()` assigned `finding.points = points` directly on `Finding` dataclass instances. While `replace()` was called in `merge_duplicates()`, the mutation pattern was fragile — any future refactor skipping `replace()` would silently corrupt analyzer state.
- **Impact:** Latent: code correctness depended on `replace()` always being called first.
- **Fix Applied:** Changed loop to `ordered[i] = replace(finding, points=points)` using `enumerate()`. Points are now always set on explicit copies.
- **Verification:** `orig.points == 0` after `assess_risk()` confirmed.

---

### MEDIUM

#### BUG-P2-M1 — `core/risk_engine.py` Unreachable Fallback Masks Misconfiguration ✅ FIXED
- **File:** `core/risk_engine.py`, line 63
- **Problem:** `classify()` ended with `return Classification.LOW` as an unreachable fallback. If `CLASSIFICATION_THRESHOLDS` ever lost its `(0, LOW)` entry, scores 0–19 would silently return `LOW` via this fallback instead of raising an error.
- **Impact:** Misconfiguration would fail silently.
- **Fix Applied:** Replaced unreachable `return Classification.LOW` with `raise ValueError(...)` that explicitly names the misconfigured threshold.
- **Verification:** `classify(-1)` now raises `ValueError`; all normal thresholds still return correct classifications.

#### BUG-P2-M3 — `core/file_identifier.py` BOM-less UTF-16 Treated as Binary
- **File:** `core/file_identifier.py`, line 49
- **Problem:** `decode_text()` returns `None` for data containing `\x00`, treating BOM-less UTF-16 source files as binary/UNKNOWN.
- **Impact:** BOM-less UTF-16 source files will not be identified or analyzed.
- **Status:** Accepted as a known limitation. BOM-less UTF-16 is uncommon and out of stated scope.

#### BUG-P2-M4 — `core/scanner.py` Low-Confidence Detection Not Surfaced to User ✅ FIXED
- **File:** `core/scanner.py`, lines 88–89 and 107–122
- **Problem:** When `identification.confidence == "low"`, no warning or `incomplete` flag was set. Users received results without knowing file type detection was unreliable.
- **Impact:** False confidence in results for files with uncertain type detection.
- **Fix Applied:** After `identify_file()`, if `confidence == "low"`, a warning message is prepended to `output.errors` and `output.incomplete = True` is set.

---

### LOW

#### BUG-P2-L2 — `core/config.py` Latent Circular Import Risk
- **File:** `core/config.py`, line 3
- **Problem:** `config.py` imports from `models.py`. If `models.py` ever imports from `config.py`, a circular import deadlock will occur at module load time.
- **Impact:** Not a bug today — a structural constraint.
- **Status:** Documented as a known constraint: `models.py` must never import from `config.py`.

#### BUG-P2-L4 — `analyzers/python_analyzer.py` Minor `yaml.load` False-Negative
- **File:** `analyzers/python_analyzer.py`, lines 198–201
- **Problem:** `yaml.load(data, Loader="SafeLoader")` (string instead of class) would match `"SafeLoader"` in `ast.dump()` and suppress the finding. Extremely unlikely in real code.
- **Status:** Accepted as a heuristic limitation.

---

## Fix Dependency Map

```
BUG-P2-H1 and BUG-P2-M1   → same file (risk_engine.py), applied together
BUG-P2-M4                  → independent (scanner.py)
All independent of Phase 1 fixes
```
