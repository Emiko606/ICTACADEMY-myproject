"""Tests for core/hashing.py using published reference values."""

import pytest

from core.hashing import compute_hashes, compute_md5, compute_sha256


@pytest.mark.parametrize(
    ("data", "md5", "sha256"),
    [
        (
            b"",
            "d41d8cd98f00b204e9800998ecf8427e",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc",
            "900150983cd24fb0d6963f7d28e17f72",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
    ],
)
def test_known_hashes(data: bytes, md5: str, sha256: str) -> None:
    assert compute_md5(data) == md5
    assert compute_sha256(data) == sha256


def test_compute_hashes_returns_both() -> None:
    hashes = compute_hashes(b"abc")
    assert hashes.md5 == compute_md5(b"abc")
    assert hashes.sha256 == compute_sha256(b"abc")


def test_small_change_changes_hash() -> None:
    assert compute_sha256(b"file-a") != compute_sha256(b"file-b")