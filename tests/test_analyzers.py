"""Tests for the analyzers, malformed input handling and ZIP safety."""

import pytest

from analyzers import (
    javascript_analyzer,
    pdf_analyzer,
    pe_analyzer,
    python_analyzer,
    zip_analyzer,
)
from core.models import AnalyzerOutput
from core.scanner import scan_file
from utils.validators import ValidationError, is_unsafe_archive_path


def rule_ids(output: AnalyzerOutput) -> set[str]:
    """Collect the rule IDs from an analyzer's findings."""
    return {finding.rule_id for finding in output.findings}


def test_safe_python_has_no_findings(safe_python) -> None:
    assert python_analyzer.analyze(safe_python).findings == []


def test_suspicious_python(suspicious_python) -> None:
    found = rule_ids(python_analyzer.analyze(suspicious_python))
    assert {"PY-ENCODED-EXEC", "PY-SHELL", "PY-NETWORK", "URL-SUSPICIOUS"} <= found
    assert "PY-DYNAMIC-EXEC" not in found  # Not counted twice


def test_invalid_python_is_incomplete() -> None:
    output = python_analyzer.analyze(b"def broken(:\n eval(x)")
    assert output.incomplete
    assert "PY-DYNAMIC-EXEC" in rule_ids(output)


def test_suspicious_javascript(suspicious_javascript) -> None:
    found = rule_ids(javascript_analyzer.analyze(suspicious_javascript))
    assert {"JS-ENCODED-EXEC", "JS-EXFILTRATION", "JS-NETWORK"} <= found
    assert "JS-DYNAMIC-EXEC" not in found


@pytest.mark.parametrize(
    "name", ["../evil.txt", "..\\evil.txt", "/etc/passwd", "C:\\Windows\\a.dll"]
)
def test_unsafe_paths(name: str) -> None:
    assert is_unsafe_archive_path(name)


def test_normal_path_is_safe() -> None:
    assert not is_unsafe_archive_path("folder/file..name.txt")


def test_zip_traversal_and_double_extension(make_zip) -> None:
    data = make_zip({"../evil.txt": b"x", "report.pdf.exe": b"x"})
    found = rule_ids(zip_analyzer.analyze(data))
    assert {"ZIP-TRAVERSAL", "ZIP-DOUBLE-EXT", "ZIP-EXECUTABLE"} <= found


def test_zip_compression_ratio(make_zip) -> None:
    data = make_zip({"zeros.bin": b"\x00" * (2 * 1024 * 1024)})
    assert "ZIP-RATIO" in rule_ids(zip_analyzer.analyze(data))


def test_nested_zip_is_inspected(make_zip) -> None:
    inner = make_zip({"../inside.txt": b"x"})
    found = rule_ids(zip_analyzer.analyze(make_zip({"inner.zip": inner})))
    assert {"ZIP-NESTED", "ZIP-TRAVERSAL"} <= found


def test_nesting_limit(make_zip) -> None:
    data = make_zip({"a.txt": b"x"})
    for _ in range(5):
        data = make_zip({"inner.zip": data})
    output = zip_analyzer.analyze(data)
    assert output.incomplete
    assert "ZIP-LIMIT" in rule_ids(output)


def test_entry_count_limit(make_zip, monkeypatch) -> None:
    monkeypatch.setattr(zip_analyzer, "MAX_ARCHIVE_ENTRIES", 2)
    data = make_zip({"a": b"1", "b": b"2", "c": b"3"})
    output = zip_analyzer.analyze(data)
    assert output.incomplete
    assert output.details["entry_count"] == 2


def test_pdf_javascript_and_attachment(make_pdf) -> None:
    data = make_pdf(script="eval('1 + 1');", attachment=True)
    found = rule_ids(pdf_analyzer.analyze(data))
    assert {"PDF-JAVASCRIPT", "PDF-JS-RISKY", "PDF-EMBEDDED"} <= found


def test_plain_pdf_has_no_findings(make_pdf) -> None:
    assert pdf_analyzer.analyze(make_pdf()).findings == []


def test_pe_writable_code_section(make_pe) -> None:
    output = pe_analyzer.analyze(make_pe(writable_code=True))
    assert not output.incomplete
    assert "PE-WX-SECTION" in rule_ids(output)


def test_apk_dynamic_loading_with_bad_manifest(fake_apk) -> None:
    result = scan_file(fake_apk, "app.apk")
    assert result.incomplete
    assert "APK-DYNAMIC-LOADING" in {item.rule_id for item in result.findings}


@pytest.mark.parametrize(
    ("data", "name"),
    [
        (b"%PDF-1.7\ngarbage", "bad.pdf"),
        (b"PK\x03\x04garbage", "bad.zip"),
        (b"PK\x03\x04garbage", "bad.apk"),
        (b"MZ\x00\x00garbage", "bad.exe"),
    ],
)
def test_malformed_files_do_not_crash(data: bytes, name: str) -> None:
    result = scan_file(data, name)
    assert result.incomplete
    assert result.errors


def test_empty_file_is_rejected() -> None:
    with pytest.raises(ValidationError):
        scan_file(b"", "empty.py")


def test_oversized_file_is_rejected(monkeypatch) -> None:
    monkeypatch.setattr("utils.validators.MAX_FILE_SIZE", 10)
    with pytest.raises(ValidationError):
        scan_file(b"x" * 11, "large.py")