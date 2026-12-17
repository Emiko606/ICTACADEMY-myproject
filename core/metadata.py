"""Collect basic metadata about an uploaded file.

Format-specific metadata (PDF author, PE compile time and so on) is
collected by the matching analyzer.
"""

from core.models import FileMetadata, FileType
from utils.helpers import format_size, utc_now_iso
from utils.validators import get_extension

MIME_TYPES: dict[FileType, str] = {
    FileType.APK: "application/vnd.android.package-archive",
    FileType.PDF: "application/pdf",
    FileType.ZIP: "application/zip",
    FileType.EXE: "application/vnd.microsoft.portable-executable",
    FileType.DLL: "application/vnd.microsoft.portable-executable",
    FileType.PYTHON: "text/x-python",
    FileType.JAVASCRIPT: "text/javascript",
    FileType.UNKNOWN: "application/octet-stream",
}


def extract_metadata(data: bytes, filename: str, detected_type: FileType) -> FileMetadata:
    """Build the general metadata record for a file.

    The MIME type is based on the detected content, not on the extension.
    """
    return FileMetadata(
        filename=filename,
        size_bytes=len(data),
        size_human=format_size(len(data)),
        extension=get_extension(filename),
        mime_type=MIME_TYPES[detected_type],
        scanned_at=utc_now_iso(),
    )