"""Central configuration: limits, scoring rules and fixed messages."""

from core.models import Classification, FileType, Severity

APP_NAME = "DRUID"
APP_TITLE = "DRUID – Intelligent Multi-Format File Security Scanner"
APP_VERSION = "1.0.0"

DISCLAIMER = (
    "DRUID performs heuristic static analysis. Findings are suspicious "
    "indicators, not confirmed malware. A low score does not guarantee "
    "that a file is safe."
)

# ---------------------------------------------------------------------------
# File and archive limits
# ---------------------------------------------------------------------------
MAX_FILE_SIZE = 50 * 1024 * 1024              # 50 MB upload limit
MAX_TEXT_SCAN_BYTES = 5 * 1024 * 1024         # Source code analysed per file
MAX_ARCHIVE_ENTRIES = 1000
MAX_ARCHIVE_TOTAL_SIZE = 200 * 1024 * 1024    # Total expanded size
MAX_ARCHIVE_ENTRY_SIZE = 20 * 1024 * 1024     # Largest entry read into memory
MAX_ARCHIVE_DEPTH = 3                         # Nested ZIP levels inspected
MAX_COMPRESSION_RATIO = 100                   # Above this is suspicious
MIN_SIZE_FOR_RATIO_CHECK = 1024 * 1024        # Ignore ratios of tiny entries
MAX_PDF_PAGES = 500
MAX_PDF_OBJECTS = 10_000
HIGH_ENTROPY_THRESHOLD = 7.2                  # Bits per byte (maximum is 8)

# ---------------------------------------------------------------------------
# Evidence limits (keeps reports readable)
# ---------------------------------------------------------------------------
MAX_EVIDENCE_ITEMS = 10
MAX_EVIDENCE_LENGTH = 200

# ---------------------------------------------------------------------------
# Risk scoring
# ---------------------------------------------------------------------------
SEVERITY_POINTS: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 5,
    Severity.MEDIUM: 12,
    Severity.HIGH: 25,
    Severity.CRITICAL: 40,
}

CATEGORY_SCORE_CAP = 45
MAX_SCORE = 100

# (minimum score, classification), checked from highest to lowest
CLASSIFICATION_THRESHOLDS: tuple[tuple[int, Classification], ...] = (
    (80, Classification.CRITICAL),
    (60, Classification.HIGH),
    (40, Classification.MODERATE),
    (20, Classification.GUARDED),
    (0, Classification.LOW),
)

CLASSIFICATION_ADVICE: dict[Classification, str] = {
    Classification.LOW: (
        "Few or no indicators were found. Still open files only from "
        "sources you trust."
    ),
    Classification.GUARDED: (
        "Some indicators were found. Confirm the file's origin and purpose "
        "before using it."
    ),
    Classification.MODERATE: (
        "Review each finding carefully before using this file."
    ),
    Classification.HIGH: (
        "Do not open or run this file until a security professional has "
        "reviewed it."
    ),
    Classification.CRITICAL: (
        "Treat this file as potentially dangerous. Isolate it, do not run "
        "it, and escalate for expert analysis."
    ),
}

# ---------------------------------------------------------------------------
# Supported extensions
# ---------------------------------------------------------------------------
EXTENSION_TYPES: dict[str, FileType] = {
    ".apk": FileType.APK,
    ".pdf": FileType.PDF,
    ".zip": FileType.ZIP,
    ".exe": FileType.EXE,
    ".dll": FileType.DLL,
    ".py": FileType.PYTHON,
    ".js": FileType.JAVASCRIPT,
}