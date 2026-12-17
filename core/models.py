"""Shared data models used across DRUID.

Every analyzer, the risk engine, the dashboard and the report generators
exchange data using the classes defined here.
"""

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    """How serious a single finding is."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Classification(StrEnum):
    """Overall risk band of a scanned file."""

    LOW = "LOW"
    GUARDED = "GUARDED"
    MODERATE = "MODERATE"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class FileType(StrEnum):
    """File types that DRUID can recognise."""

    APK = "APK"
    PDF = "PDF"
    ZIP = "ZIP"
    EXE = "EXE"
    DLL = "DLL"
    PYTHON = "PYTHON"
    JAVASCRIPT = "JAVASCRIPT"
    UNKNOWN = "UNKNOWN"


@dataclass
class Finding:
    """A single suspicious (or informational) indicator.

    A finding is an indicator only. It is not proof that a file is malware.
    """

    rule_id: str                 # Unique rule name, e.g. "PY-EXEC"
    title: str                   # Short human-readable name
    description: str             # Why this indicator matters
    severity: Severity
    category: str                # Used to cap scores of related rules
    recommendation: str = ""
    evidence: list[str] = field(default_factory=list)
    points: int = 0              # Set by the risk engine, not by analyzers


@dataclass
class AnalyzerOutput:
    """What every format-specific analyzer returns."""

    findings: list[Finding] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)  # Format-specific data
    errors: list[str] = field(default_factory=list)
    incomplete: bool = False     # True if the file was not fully analysed


@dataclass
class FileIdentification:
    """Result of comparing a file's content with its extension."""

    detected_type: FileType
    extension: str               # Lowercase, including the dot, e.g. ".pdf"
    expected_type: FileType      # Type suggested by the extension
    mismatch: bool
    confidence: str              # "high", "medium" or "low"
    description: str


@dataclass
class FileMetadata:
    """Basic facts about the uploaded file."""

    filename: str
    size_bytes: int
    size_human: str
    extension: str
    mime_type: str
    scanned_at: str              # ISO 8601 timestamp in UTC


@dataclass
class FileHashes:
    """Cryptographic fingerprints of the file."""

    md5: str
    sha256: str


@dataclass
class ScanResult:
    """The complete result of scanning one file."""

    metadata: FileMetadata
    hashes: FileHashes
    identification: FileIdentification
    findings: list[Finding] = field(default_factory=list)
    score: int = 0
    classification: Classification = Classification.LOW
    details: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    incomplete: bool = False
    recommendations: list[str] = field(default_factory=list)

    def severity_counts(self) -> dict[str, int]:
        """Count findings for each severity level."""
        counts = {severity.value: 0 for severity in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        """Convert the result into plain dictionaries for reporting."""
        data = asdict(self)
        data["severity_counts"] = self.severity_counts()
        return data