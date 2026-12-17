"""Input validation for uploads and archive entry names."""

import re

from core.config import MAX_FILE_SIZE
from utils.helpers import format_size

MAX_FILENAME_LENGTH = 150

# Unicode characters that can visually reverse or disguise a filename
BIDI_CHARACTERS = frozenset(
    "\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)


class ValidationError(ValueError):
    """Raised when an uploaded file cannot be accepted for scanning."""


def get_extension(filename: str) -> str:
    """Return the lowercase final extension, including the dot.

    Unlike pathlib, this also treats a file named '.py' as having
    the '.py' extension.
    """
    base_name = filename.replace("\\", "/").split("/")[-1].rstrip(" .")
    dot_index = base_name.rfind(".")
    if dot_index == -1:
        return ""
    return base_name[dot_index:].lower()


def sanitize_filename(filename: str) -> str:
    """Remove directory parts and unprintable characters from a filename."""
    base_name = filename.replace("\\", "/").split("/")[-1]
    printable = "".join(char for char in base_name if char.isprintable())
    cleaned = printable.strip().rstrip(" .")

    if not cleaned:
        return "unnamed_file"

    if len(cleaned) > MAX_FILENAME_LENGTH:
        # Shorten the middle part but keep the extension
        extension = get_extension(cleaned)[:20]
        cleaned = cleaned[: MAX_FILENAME_LENGTH - len(extension)] + extension

    return cleaned


def has_bidi_characters(filename: str) -> bool:
    """Check for text-direction characters used to disguise extensions."""
    return any(char in BIDI_CHARACTERS for char in filename)


def validate_upload(filename: str, data: bytes) -> str:
    """Validate an upload and return its sanitized filename.

    Raises:
        ValidationError: if the file is empty or larger than the limit.
    """
    if not data:
        raise ValidationError("The file is empty, so there is nothing to scan.")

    if len(data) > MAX_FILE_SIZE:
        raise ValidationError(
            f"The file is {format_size(len(data))}. "
            f"The maximum allowed size is {format_size(MAX_FILE_SIZE)}."
        )

    return sanitize_filename(filename)


def is_unsafe_archive_path(entry_name: str) -> bool:
    """Return True if an archive entry could escape the extraction folder."""
    if not entry_name or "\x00" in entry_name:
        return True

    normalized = entry_name.replace("\\", "/")

    # Absolute paths such as /etc/passwd or C:/Windows
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        return True

    # Parent directory references such as ../../file
    return any(part.rstrip(" ") == ".." for part in normalized.split("/"))