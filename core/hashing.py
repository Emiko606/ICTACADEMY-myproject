"""Cryptographic fingerprints for scanned files.

MD5 is provided only for looking up files in older databases. It is not
collision resistant, so use SHA-256 to identify a file reliably.
"""

import hashlib

from core.models import FileHashes


def compute_md5(data: bytes) -> str:
    """Return the MD5 hex digest of the data."""
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def compute_sha256(data: bytes) -> str:
    """Return the SHA-256 hex digest of the data."""
    return hashlib.sha256(data).hexdigest()


def compute_hashes(data: bytes) -> FileHashes:
    """Return both hashes of the data."""
    return FileHashes(md5=compute_md5(data), sha256=compute_sha256(data))