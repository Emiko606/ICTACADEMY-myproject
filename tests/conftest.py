"""Shared pytest fixtures that build harmless synthetic test files.

Nothing here is malware, and no sample is ever executed.
"""

import io
import struct
import zipfile
from collections.abc import Callable

import pytest
from pypdf import PdfWriter
from pypdf.generic import DictionaryObject, NameObject, TextStringObject

SAFE_PYTHON = b"""def add(first: int, second: int) -> int:
    return first + second
"""

# Only parsed by the analyzer, never run
SUSPICIOUS_PYTHON = b"""import base64
import os
import socket

exec(base64.b64decode("cHJpbnQoJ2hpJyk="))
os.system("echo harmless")
link = "http://192.0.2.10/test"
"""

SUSPICIOUS_JAVASCRIPT = b"""const data = document.cookie;
eval(atob("Y29uc29sZS5sb2coMSk="));
fetch("http://192.0.2.10/collect");
"""


@pytest.fixture
def safe_python() -> bytes:
    """A harmless Python program."""
    return SAFE_PYTHON


@pytest.fixture
def suspicious_python() -> bytes:
    """Python text containing several suspicious indicators."""
    return SUSPICIOUS_PYTHON


@pytest.fixture
def suspicious_javascript() -> bytes:
    """JavaScript text containing several suspicious indicators."""
    return SUSPICIOUS_JAVASCRIPT


@pytest.fixture
def make_zip() -> Callable[..., bytes]:
    """Return a function that builds a ZIP from {entry name: content}."""

    def build(entries: dict[str, bytes], compress: bool = True) -> bytes:
        buffer = io.BytesIO()
        method = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
        with zipfile.ZipFile(buffer, "w", compression=method) as archive:
            for name, content in entries.items():
                archive.writestr(name, content)
        return buffer.getvalue()

    return build


@pytest.fixture
def make_pdf() -> Callable[..., bytes]:
    """Return a function that builds a one-page PDF."""

    def build(script: str | None = None, attachment: bool = False) -> bytes:
        writer = PdfWriter()
        writer.add_blank_page(width=200, height=200)
        if script:
            # Built by hand so it works across different pypdf versions
            action = DictionaryObject({
                NameObject("/S"): NameObject("/JavaScript"),
                NameObject("/JS"): TextStringObject(script),
            })
            writer._root_object[NameObject("/OpenAction")] = action
        if attachment:
            writer.add_attachment("note.txt", b"harmless attachment")
        buffer = io.BytesIO()
        writer.write(buffer)
        return buffer.getvalue()

    return build


@pytest.fixture
def make_pe() -> Callable[..., bytes]:
    """Return a function that builds a tiny, non-functional PE file."""

    def build(is_dll: bool = False, writable_code: bool = False) -> bytes:
        dos_header = b"MZ" + b"\x00" * 58 + struct.pack("<I", 64)
        characteristics = 0x0102 | (0x2000 if is_dll else 0)
        coff_header = struct.pack(
            "<HHIIIHH", 0x14C, 1, 0, 0, 0, 224, characteristics
        )
        optional_header = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x10B, 14, 0,                       # PE32 magic and linker version
            0x200, 0, 0,                        # Code and data sizes
            0x1000, 0x1000, 0x2000,             # Entry point and bases
            0x400000, 0x1000, 0x200,            # Image base and alignments
            6, 0, 0, 0, 6, 0,                   # Version numbers
            0, 0x2000, 0x200, 0,                # Image and header sizes
            3, 0,                               # Console subsystem
            0x100000, 0x1000, 0x100000, 0x1000, # Stack and heap sizes
            0, 16,                              # Flags and directory count
        ) + b"\x00" * 128
        section_flags = 0xE0000020 if writable_code else 0x60000020
        section_header = struct.pack(
            "<8sIIIIIIHHI",
            b".text", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, section_flags,
        )
        headers = dos_header + b"PE\x00\x00" + coff_header
        headers += optional_header + section_header
        return headers.ljust(0x200, b"\x00") + b"\x00" * 0x200

    return build


@pytest.fixture
def fake_apk(make_zip: Callable[..., bytes]) -> bytes:
    """An APK-shaped ZIP with an invalid manifest and a marker string."""
    return make_zip({
        "AndroidManifest.xml": b"not a real binary manifest",
        "classes.dex": b"dex\n035\x00 Ldalvik/system/DexClassLoader;",
    })