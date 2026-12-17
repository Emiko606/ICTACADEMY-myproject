"""Static inspection of ZIP archives.

Nothing is ever extracted to disk. Nested archives are read into memory
with strict size and depth limits.
"""

import io
import stat
import zipfile
from dataclasses import dataclass, field

from analyzers.common import make_finding
from core.config import (
    MAX_ARCHIVE_DEPTH,
    MAX_ARCHIVE_ENTRIES,
    MAX_ARCHIVE_ENTRY_SIZE,
    MAX_ARCHIVE_TOTAL_SIZE,
    MAX_COMPRESSION_RATIO,
    MIN_SIZE_FOR_RATIO_CHECK,
)
from core.models import AnalyzerOutput, Severity
from utils.helpers import format_size, truncate
from utils.validators import get_extension, has_bidi_characters, is_unsafe_archive_path

# rule_id: (title, description, severity, category, recommendation)
RULES = {
    "ZIP-TRAVERSAL": (
        "Path traversal entry",
        "An entry name could write outside the extraction folder.",
        Severity.CRITICAL, "archive-path",
        "Do not extract this archive.",
    ),
    "ZIP-SYMLINK": (
        "Symbolic link entry",
        "Symbolic links can redirect extraction to other locations.",
        Severity.MEDIUM, "archive-path",
        "Extract only with a tool that ignores symbolic links.",
    ),
    "ZIP-RATIO": (
        "Extreme compression ratio",
        "A very high ratio can indicate a decompression (zip) bomb.",
        Severity.HIGH, "archive-bomb",
        "Do not extract this archive on an important system.",
    ),
    "ZIP-LIMIT": (
        "Archive exceeds inspection limits",
        "The archive is too large or deeply nested to inspect completely.",
        Severity.MEDIUM, "archive-bomb",
        "Inspect the archive manually in an isolated environment.",
    ),
    "ZIP-EXECUTABLE": (
        "Executable or script inside archive",
        "The archive contains files that can run on a computer.",
        Severity.LOW, "content",
        "Do not run extracted programs without verifying their source.",
    ),
    "ZIP-DOUBLE-EXT": (
        "Disguised double extension",
        "A program is named to look like a document or image.",
        Severity.HIGH, "filename",
        "Do not open this entry.",
    ),
    "ZIP-BIDI": (
        "Deceptive filename characters",
        "Text-direction characters can disguise a file's real extension.",
        Severity.HIGH, "filename",
        "Do not open files with disguised names.",
    ),
    "ZIP-ENCRYPTED": (
        "Password-protected entries",
        "Encrypted contents cannot be inspected.",
        Severity.MEDIUM, "content",
        "Be cautious, especially if the password came with the file.",
    ),
    "ZIP-NESTED": (
        "Nested archives",
        "Archives inside archives can hide content from scanners.",
        Severity.LOW, "content", "",
    ),
}

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs",
    ".jar", ".msi", ".hta", ".lnk", ".sh",
}
DECOY_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".tar", ".jar", ".apk"}
MAX_LISTED_ENTRIES = 200


@dataclass
class _State:
    """Totals collected while walking the archive and nested archives."""

    hits: dict[str, list[str]] = field(default_factory=dict)
    entries: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    entry_count: int = 0
    total_size: int = 0
    bytes_read: int = 0
    incomplete: bool = False

    def add(self, rule_id: str, evidence: str) -> None:
        """Record evidence for a rule."""
        self.hits.setdefault(rule_id, []).append(evidence)

    def mark_incomplete(self, message: str) -> None:
        """Remember that part of the archive was not inspected."""
        self.incomplete = True
        if message not in self.errors and len(self.errors) < 20:
            self.errors.append(message)


def _check_name(name: str, label: str, state: _State) -> None:
    """Run all filename-based checks on one entry."""
    if is_unsafe_archive_path(name):
        state.add("ZIP-TRAVERSAL", label)
    if has_bidi_characters(name):
        state.add("ZIP-BIDI", label)

    base_name = name.replace("\\", "/").rsplit("/", 1)[-1]
    extension = get_extension(base_name)
    if extension in EXECUTABLE_EXTENSIONS:
        state.add("ZIP-EXECUTABLE", label)
        inner = get_extension(base_name[: -len(extension)].rstrip())
        if inner in DECOY_EXTENSIONS:
            state.add("ZIP-DOUBLE-EXT", label)


def _read_nested(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, label: str, state: _State
) -> bytes | None:
    """Safely read a possible nested archive into memory."""
    too_large = info.file_size > MAX_ARCHIVE_ENTRY_SIZE
    over_budget = state.bytes_read + info.file_size > MAX_ARCHIVE_TOTAL_SIZE
    if too_large or over_budget:
        state.add("ZIP-LIMIT", f"{label} was too large to open")
        state.mark_incomplete("Some nested archives were too large to inspect.")
        return None

    try:
        with archive.open(info) as handle:
            content = handle.read(MAX_ARCHIVE_ENTRY_SIZE + 1)
    except Exception:  # Damaged or unsupported compression
        state.mark_incomplete(f"Could not read {truncate(label, 80)}.")
        return None

    state.bytes_read += len(content)
    return content


def _inspect(data: bytes, depth: int, prefix: str, state: _State) -> None:
    """Inspect one archive level."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except Exception:  # Malformed archives can raise many exception types
        state.mark_incomplete(f"{prefix or 'The archive'} is damaged or unreadable.")
        return

    with archive:
        for info in archive.infolist():
            if state.entry_count >= MAX_ARCHIVE_ENTRIES:
                state.add("ZIP-LIMIT", f"More than {MAX_ARCHIVE_ENTRIES} entries")
                state.mark_incomplete("The archive has too many entries.")
                return

            state.entry_count += 1
            state.total_size += info.file_size
            label = prefix + info.filename
            _check_name(info.filename, label, state)

            if stat.S_ISLNK(info.external_attr >> 16):
                state.add("ZIP-SYMLINK", label)

            ratio = info.file_size / max(info.compress_size, 1)
            if info.file_size >= MIN_SIZE_FOR_RATIO_CHECK and ratio > MAX_COMPRESSION_RATIO:
                state.add("ZIP-RATIO", f"{label} (ratio {ratio:.0f}:1)")

            if len(state.entries) < MAX_LISTED_ENTRIES:
                state.entries.append({
                    "name": truncate(label),
                    "size": info.file_size,
                    "compressed": info.compress_size,
                })

            if info.is_dir():
                continue
            is_archive = get_extension(info.filename) in ARCHIVE_EXTENSIONS
            if is_archive:
                state.add("ZIP-NESTED", label)
            if info.flag_bits & 0x1:
                state.add("ZIP-ENCRYPTED", label)
                state.mark_incomplete("Encrypted entries were not inspected.")
                continue

            if get_extension(info.filename) in {".zip", ".jar", ".apk"}:
                if depth >= MAX_ARCHIVE_DEPTH:
                    state.add("ZIP-LIMIT", f"{label} exceeds the nesting limit")
                    state.mark_incomplete("Deeply nested archives were not inspected.")
                    continue
                content = _read_nested(archive, info, label, state)
                if content is not None:
                    _inspect(content, depth + 1, f"{label} > ", state)


def analyze(data: bytes) -> AnalyzerOutput:
    """Analyse a ZIP archive without extracting it."""
    state = _State()
    _inspect(data, 0, "", state)

    if state.total_size > MAX_ARCHIVE_TOTAL_SIZE:
        state.add("ZIP-LIMIT", f"Expanded size is {format_size(state.total_size)}")
        state.mark_incomplete("The expanded size exceeds the inspection limit.")

    findings = [
        make_finding(rule_id, *RULES[rule_id], evidence)
        for rule_id, evidence in state.hits.items()
    ]
    details = {
        "entry_count": state.entry_count,
        "total_uncompressed_size": format_size(state.total_size),
        "entries": state.entries,
    }
    return AnalyzerOutput(findings, details, state.errors, state.incomplete)