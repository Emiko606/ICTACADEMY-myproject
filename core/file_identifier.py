"""Identify the real type of a file from its content.

Binary formats are recognised by their magic bytes. Python and JavaScript
have no magic bytes, so they are recognised by extension and text patterns.
Nothing in this module executes or imports the scanned data.
"""

import codecs
import io
import re
import struct
import zipfile

from core.config import EXTENSION_TYPES
from core.models import FileIdentification, FileType
from utils.validators import get_extension

ZIP_SIGNATURES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
PDF_SIGNATURE = b"%PDF-"
PE_DLL_FLAG = 0x2000

# Extensions that legitimately contain Windows PE files
OTHER_PE_EXTENSIONS = {".sys", ".ocx", ".scr", ".cpl", ".pyd", ".drv", ".efi"}
SCRIPT_EXTENSIONS = {".py", ".js"}

SAMPLE_SIZE = 64 * 1024  # Characters examined by the script heuristics

PYTHON_PATTERNS = (
    r"^[ \t]*def \w+\(",
    r"^[ \t]*import [\w.]+(?:[ \t]+as[ \t]+\w+)?[ \t]*\r?$",
    r"^[ \t]*from [\w.]+ import ",
    r"^[ \t]*class \w+[^\n;{]*:[ \t]*\r?$",
    r"if __name__ == ",
)
JAVASCRIPT_PATTERNS = (
    r"\bfunction\b[ \t]*\w*[ \t]*\(",
    r"\b(?:const|let|var)[ \t]+\w+[ \t]*=",
    r"=>",
    r"\b(?:console|document|window)\.\w+",
    r"\brequire[ \t]*\(",
)


def decode_text(data: bytes) -> str | None:
    """Decode bytes as text, or return None if the data looks binary."""
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors="replace")

    if b"\x00" in data:
        return None

    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("latin-1")

    # Too many control characters means this is not really text
    sample = text[:SAMPLE_SIZE]
    control_count = sum(1 for char in sample if ord(char) < 32 and char not in "\t\r\n\f")
    if sample and control_count / len(sample) > 0.05:
        return None
    return text


def _detect_pe(data: bytes, extension: str) -> tuple[FileType, str, str] | None:
    """Detect Windows executables and DLLs."""
    if not data.startswith(b"MZ"):
        return None

    if len(data) >= 64:
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        has_header = data[pe_offset:pe_offset + 4] == b"PE\x00\x00"
        if has_header and len(data) >= pe_offset + 24:
            characteristics = struct.unpack_from("<H", data, pe_offset + 22)[0]
            if characteristics & PE_DLL_FLAG:
                return FileType.DLL, "high", "Windows DLL (PE header)"
            return FileType.EXE, "high", "Windows executable (PE header)"

    # "MZ" alone could be the start of a text file, so require more evidence
    if b"\x00" in data or extension in {".exe", ".dll"}:
        return FileType.EXE, "low", "MZ signature without a valid PE header"
    return None


def _detect_zip(data: bytes, extension: str) -> tuple[FileType, str, str]:
    """Tell an APK apart from an ordinary ZIP archive."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = set(archive.namelist())
    except Exception:  # Malformed archives can raise many exception types
        file_type = FileType.APK if extension == ".apk" else FileType.ZIP
        return file_type, "low", "ZIP signature, but the archive is damaged"

    if "AndroidManifest.xml" in names:
        return FileType.APK, "high", "Android package (ZIP with a manifest)"
    return FileType.ZIP, "high", "ZIP-based archive"


def _detect_script(text: str, extension: str) -> tuple[FileType, str, str]:
    """Guess whether text is Python or JavaScript source code."""
    if extension == ".py":
        return FileType.PYTHON, "medium", "Text file with a Python extension"
    if extension == ".js":
        return FileType.JAVASCRIPT, "medium", "Text file with a JavaScript extension"

    sample = text[:SAMPLE_SIZE]
    first_line = sample.split("\n", 1)[0]
    if first_line.startswith("#!") and "python" in first_line:
        return FileType.PYTHON, "medium", "Python shebang line"
    if first_line.startswith("#!") and "node" in first_line:
        return FileType.JAVASCRIPT, "medium", "Node.js shebang line"

    python_score = sum(bool(re.search(p, sample, re.MULTILINE)) for p in PYTHON_PATTERNS)
    js_score = sum(bool(re.search(p, sample, re.MULTILINE)) for p in JAVASCRIPT_PATTERNS)

    if python_score >= 2 and python_score > js_score:
        return FileType.PYTHON, "low", "Text that resembles Python code"
    if js_score >= 2 and js_score > python_score:
        return FileType.JAVASCRIPT, "low", "Text that resembles JavaScript code"
    return FileType.UNKNOWN, "low", "Plain text of an unsupported type"


def _detect(data: bytes, extension: str) -> tuple[FileType, str, str]:
    """Return (detected type, confidence, description)."""
    pe_result = _detect_pe(data, extension)
    if pe_result:
        return pe_result

    if data.startswith(ZIP_SIGNATURES):
        return _detect_zip(data, extension)

    # PDF readers accept a header within the first 1024 bytes. Scripts that
    # merely mention "%PDF-" must still be analysed as scripts.
    starts_as_pdf = data[:1024].lstrip().startswith(PDF_SIGNATURE)
    if starts_as_pdf or (
        extension not in SCRIPT_EXTENSIONS and PDF_SIGNATURE in data[:1024]
    ):
        return FileType.PDF, "high", "PDF document"

    # ZIP files may have extra data placed before the first entry
    if extension in {".zip", ".apk"} and zipfile.is_zipfile(io.BytesIO(data)):
        return _detect_zip(data, extension)

    text = decode_text(data)
    if text is not None:
        return _detect_script(text, extension)

    return FileType.UNKNOWN, "low", "Unrecognised binary data"


def identify_file(data: bytes, filename: str) -> FileIdentification:
    """Compare the file's content with the type its extension suggests."""
    extension = get_extension(filename)
    detected, confidence, description = _detect(data, extension)
    expected = EXTENSION_TYPES.get(extension, FileType.UNKNOWN)

    if expected != FileType.UNKNOWN:
        mismatch = detected != expected
    elif detected in {FileType.EXE, FileType.DLL}:
        mismatch = extension not in OTHER_PE_EXTENSIONS
    else:
        # A program or document hiding behind an unrelated extension
        mismatch = detected in {FileType.APK, FileType.PDF}

    return FileIdentification(
        detected_type=detected,
        extension=extension,
        expected_type=expected,
        mismatch=mismatch,
        confidence=confidence,
        description=description,
    )