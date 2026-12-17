"""Coordinate the complete scan of one file."""

from collections.abc import Callable

from analyzers import (
    apk_analyzer,
    javascript_analyzer,
    pdf_analyzer,
    pe_analyzer,
    python_analyzer,
    zip_analyzer,
)
from analyzers.common import make_finding
from core.file_identifier import identify_file
from core.hashing import compute_hashes
from core.metadata import extract_metadata
from core.models import (
    AnalyzerOutput,
    FileIdentification,
    FileType,
    Finding,
    ScanResult,
    Severity,
)
from core.risk_engine import assess_risk
from utils.helpers import get_logger
from utils.validators import has_bidi_characters, validate_upload

logger = get_logger("scanner")

ANALYZERS: dict[FileType, Callable[[bytes], AnalyzerOutput]] = {
    FileType.APK: apk_analyzer.analyze,
    FileType.PDF: pdf_analyzer.analyze,
    FileType.ZIP: zip_analyzer.analyze,
    FileType.EXE: pe_analyzer.analyze,
    FileType.DLL: pe_analyzer.analyze,
    FileType.PYTHON: python_analyzer.analyze,
    FileType.JAVASCRIPT: javascript_analyzer.analyze,
}

PROGRAM_TYPES = {
    FileType.APK, FileType.EXE, FileType.DLL, FileType.PYTHON, FileType.JAVASCRIPT,
}


def _identity_findings(filename: str, identification: FileIdentification) -> list[Finding]:
    """Create findings about the file's name and type."""
    findings = []

    if identification.mismatch:
        disguised_program = identification.detected_type in PROGRAM_TYPES
        findings.append(make_finding(
            "FILE-MISMATCH",
            "Extension does not match content",
            "The file's content differs from what its name suggests.",
            Severity.HIGH if disguised_program else Severity.MEDIUM,
            "identity",
            "Do not trust the file extension. Confirm the file's origin.",
            [
                f"Extension '{identification.extension or '(none)'}', "
                f"detected {identification.detected_type.value}"
            ],
        ))

    if has_bidi_characters(filename):
        findings.append(make_finding(
            "FILE-BIDI",
            "Deceptive filename characters",
            "Text-direction characters can disguise the real extension.",
            Severity.HIGH,
            "identity",
            "Do not open files with disguised names.",
            [filename.encode("unicode_escape").decode("ascii")],
        ))

    return findings


def scan_file(data: bytes, filename: str) -> ScanResult:
    """Scan a file held in memory and return the complete result.

    The file is never written to disk, executed or imported.

    Raises:
        ValidationError: if the file is empty or too large.
    """
    safe_name = validate_upload(filename, data)
    identification = identify_file(data, safe_name)
    detected = identification.detected_type

    low_confidence_warning = None
    if identification.confidence == "low":
        low_confidence_warning = (
            f"File type detection had low confidence "
            f"({identification.description}). Results may be incomplete."
        )

    analyzer = ANALYZERS.get(detected)
    if analyzer is None:
        output = AnalyzerOutput(
            errors=["This file type is not supported, so its content was not analysed."],
            incomplete=True,
        )
    else:
        try:
            output = analyzer(data)
        except Exception as error:  # Last line of defence against parser bugs
            logger.error("%s analyzer failed: %s", detected.value, type(error).__name__)
            output = AnalyzerOutput(
                errors=[f"The analyzer failed ({type(error).__name__})."],
                incomplete=True,
            )

    if low_confidence_warning:
        output.errors.insert(0, low_confidence_warning)
        output.incomplete = True

    findings = _identity_findings(safe_name, identification) + output.findings
    assessment = assess_risk(findings, output.incomplete)

    logger.info("Scan finished: type=%s score=%d", detected.value, assessment.score)

    return ScanResult(
        metadata=extract_metadata(data, safe_name, detected),
        hashes=compute_hashes(data),
        identification=identification,
        findings=assessment.findings,
        score=assessment.score,
        classification=assessment.classification,
        details=output.details,
        errors=output.errors,
        incomplete=output.incomplete,
        recommendations=assessment.recommendations,
    )