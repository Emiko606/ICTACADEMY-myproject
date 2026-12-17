"""Tests for JSON, HTML and PDF report generation."""

import io
import json

import pytest
from pypdf import PdfReader

from core.models import ScanResult
from core.scanner import scan_file
from reports.html_report import generate_html_report
from reports.json_report import generate_json_report
from reports.pdf_report import generate_pdf_report


@pytest.fixture
def result(suspicious_python) -> ScanResult:
    """A real scan result for a synthetic file with an awkward name."""
    return scan_file(suspicious_python, "<img src=x>.py")


def test_json_report_contains_actual_results(result: ScanResult) -> None:
    report = json.loads(generate_json_report(result))["result"]
    assert report["score"] == result.score
    assert report["hashes"]["sha256"] == result.hashes.sha256
    assert len(report["findings"]) == len(result.findings)
    assert report["recommendations"]


def test_html_report_escapes_file_content(result: ScanResult) -> None:
    page = generate_html_report(result).decode("utf-8")
    assert "<img src=x>" not in page
    assert "&lt;img src=x&gt;" in page
    assert result.hashes.sha256 in page
    assert f"Score: {result.score}/100" in page


def test_pdf_report_is_readable(result: ScanResult) -> None:
    data = generate_pdf_report(result)
    assert data.startswith(b"%PDF-")

    reader = PdfReader(io.BytesIO(data))
    text = "".join(page.extract_text() for page in reader.pages)
    assert f"Score: {result.score}/100" in text
    assert result.hashes.md5 in text
    assert "Recommendations" in text