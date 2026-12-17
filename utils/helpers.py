"""Small reusable helper functions."""

import logging
import re
from collections.abc import Iterable
from datetime import datetime, timezone

from core.config import MAX_EVIDENCE_ITEMS, MAX_EVIDENCE_LENGTH


def get_logger(name: str) -> logging.Logger:
    """Return a DRUID logger, configuring the shared handler only once.

    Log events and errors only. Never log the contents of scanned files.
    """
    root_logger = logging.getLogger("druid")
    if not root_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s")
        )
        root_logger.addHandler(handler)
        root_logger.setLevel(logging.INFO)
    return root_logger.getChild(name)


def utc_now_iso() -> str:
    """Return the current UTC time, e.g. '2026-01-31T10:15:00+00:00'."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def format_size(size_bytes: int) -> str:
    """Convert a byte count into a readable string such as '1.50 MB'."""
    if size_bytes < 1024:
        return f"{size_bytes} B"

    size = float(size_bytes)
    for unit in ("KB", "MB", "GB"):
        size /= 1024
        if size < 1024:
            return f"{size:.2f} {unit}"
    return f"{size / 1024:.2f} TB"


def truncate(text: str, max_length: int = MAX_EVIDENCE_LENGTH) -> str:
    """Replace unprintable characters and shorten long text."""
    cleaned = "".join(char if char.isprintable() else " " for char in str(text))
    if len(cleaned) <= max_length:
        return cleaned
    return cleaned[: max_length - 3] + "..."


def limit_evidence(items: Iterable[str]) -> list[str]:
    """Clean, de-duplicate and cap a collection of evidence strings."""
    unique: list[str] = []
    seen: set[str] = set()

    for item in items:
        cleaned = truncate(item)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            unique.append(cleaned)
        if len(unique) >= MAX_EVIDENCE_ITEMS:
            break

    return unique


def report_filename(original_name: str, extension: str) -> str:
    """Build a safe download name for a report."""
    safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", original_name).strip("._")
    return f"druid_report_{safe_stem[:80] or 'file'}.{extension}"