"""Tests for file type detection and extension mismatches."""

import pytest

from core.file_identifier import identify_file
from core.models import FileType


def test_pdf_is_detected() -> None:
    result = identify_file(b"%PDF-1.7\n%%EOF", "document.pdf")
    assert result.detected_type == FileType.PDF
    assert not result.mismatch


def test_zip_and_apk_are_distinguished(make_zip, fake_apk) -> None:
    archive = identify_file(make_zip({"a.txt": b"hello"}), "files.zip")
    apk = identify_file(fake_apk, "app.apk")
    assert archive.detected_type == FileType.ZIP
    assert apk.detected_type == FileType.APK


@pytest.mark.parametrize(
    ("is_dll", "name", "expected"),
    [(False, "tool.exe", FileType.EXE), (True, "library.dll", FileType.DLL)],
)
def test_pe_types(make_pe, is_dll: bool, name: str, expected: FileType) -> None:
    result = identify_file(make_pe(is_dll=is_dll), name)
    assert result.detected_type == expected
    assert result.confidence == "high"
    assert not result.mismatch


def test_executable_disguised_as_pdf(make_pe) -> None:
    result = identify_file(make_pe(), "invoice.pdf")
    assert result.detected_type == FileType.EXE
    assert result.expected_type == FileType.PDF
    assert result.mismatch


def test_pdf_with_unrelated_extension_is_mismatch() -> None:
    result = identify_file(b"%PDF-1.7\n", "photo.jpg")
    assert result.mismatch


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (b"import os\n\ndef main():\n    pass\n", FileType.PYTHON),
        (b"const a = 1;\nconsole.log(a);\n", FileType.JAVASCRIPT),
        (b"just an ordinary sentence", FileType.UNKNOWN),
    ],
)
def test_text_without_extension(content: bytes, expected: FileType) -> None:
    assert identify_file(content, "noextension").detected_type == expected


def test_script_mentioning_pdf_signature_stays_python() -> None:
    result = identify_file(b"SIGNATURE = b'%PDF-'\n", "checker.py")
    assert result.detected_type == FileType.PYTHON


def test_unknown_binary() -> None:
    result = identify_file(bytes(range(256)), "data.bin")
    assert result.detected_type == FileType.UNKNOWN


def test_damaged_zip_has_low_confidence() -> None:
    result = identify_file(b"PK\x03\x04broken", "bad.zip")
    assert result.detected_type == FileType.ZIP
    assert result.confidence == "low"