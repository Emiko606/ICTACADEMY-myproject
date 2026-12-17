"""Static analysis of Windows EXE and DLL files using pefile.

The headers are parsed as data. The program is never loaded or executed.
"""

import re
import time
from datetime import datetime, timezone

import pefile

from analyzers.common import (
    extract_urls,
    make_finding,
    shannon_entropy,
    url_findings,
)
from core.config import HIGH_ENTROPY_THRESHOLD, MAX_TEXT_SCAN_BYTES
from core.models import AnalyzerOutput, Severity
from utils.helpers import get_logger, truncate

logger = get_logger("pe")

# rule_id: (title, description, severity, category, recommendation)
RULES = {
    "PE-INJECTION": (
        "Process injection APIs",
        "Several imported functions can be combined to run code in another process.",
        Severity.HIGH, "imports",
        "Have the program analysed before running it.",
    ),
    "PE-MEMORY": (
        "Cross-process memory API",
        "One function that can modify another process was imported.",
        Severity.LOW, "imports", "",
    ),
    "PE-KEYLOG": (
        "Keyboard monitoring APIs",
        "The program can observe key presses or install input hooks.",
        Severity.MEDIUM, "imports",
        "Confirm that the program needs keyboard monitoring.",
    ),
    "PE-DOWNLOAD": (
        "File download API",
        "The program can download files from the internet.",
        Severity.MEDIUM, "network",
        "Verify the publisher and the download sources.",
    ),
    "PE-NETWORK": (
        "Network APIs", "The program can communicate over a network.",
        Severity.LOW, "network", "",
    ),
    "PE-PROCESS": (
        "Process launch APIs", "The program can start other programs.",
        Severity.LOW, "imports", "",
    ),
    "PE-PERSISTENCE": (
        "Registry or service changes",
        "The program can change settings or install services.",
        Severity.LOW, "system",
        "Check for unexpected startup entries or services.",
    ),
    "PE-ANTIDEBUG": (
        "Debugger detection",
        "The program checks for debuggers. Many normal programs do too.",
        Severity.LOW, "evasion", "",
    ),
    "PE-CRYPTO": (
        "Encryption APIs", "The program can encrypt data.",
        Severity.LOW, "system", "",
    ),
    "PE-ENTROPY": (
        "High-entropy section",
        "A section looks compressed or encrypted, which can indicate packing.",
        Severity.MEDIUM, "packing",
        "Treat packed programs from unknown sources with caution.",
    ),
    "PE-PACKER": (
        "Known packer section name",
        "Section names match a common executable packer.",
        Severity.MEDIUM, "packing",
        "Packing hides content; verify the file's origin.",
    ),
    "PE-WX-SECTION": (
        "Writable and executable section",
        "Code in this section can modify itself.",
        Severity.HIGH, "structure",
        "Do not run the file without further analysis.",
    ),
    "PE-ENTRY-POINT": (
        "Unusual entry point",
        "The program's start address is outside every section.",
        Severity.MEDIUM, "structure",
        "Have the file structure reviewed.",
    ),
    "PE-TIMESTAMP": (
        "Future compile time",
        "The header date is in the future. Some build tools cause this.",
        Severity.LOW, "structure", "",
    ),
    "PE-UNSIGNED": (
        "No embedded signature",
        "No Authenticode signature is embedded. Catalog signing is not checked.",
        Severity.INFO, "trust", "",
    ),
}

# rule_id: functions that trigger it (without the A/W suffix)
API_GROUPS = {
    "PE-INJECTION": {
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
        "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext",
    },
    "PE-KEYLOG": {"SetWindowsHookEx", "GetAsyncKeyState"},
    "PE-DOWNLOAD": {"URLDownloadToFile", "URLDownloadToCacheFile"},
    "PE-NETWORK": {"InternetOpen", "InternetConnect", "WinHttpOpen", "WSAStartup"},
    "PE-PROCESS": {"CreateProcess", "WinExec", "ShellExecute", "ShellExecuteEx"},
    "PE-PERSISTENCE": {"RegSetValueEx", "CreateService"},
    "PE-ANTIDEBUG": {"IsDebuggerPresent", "CheckRemoteDebuggerPresent"},
    "PE-CRYPTO": {"CryptEncrypt", "BCryptEncrypt"},
}
WATCHED_APIS = set().union(*API_GROUPS.values())
PACKER_SECTIONS = {"upx0", "upx1", "upx2", ".aspack", ".adata", ".mpress1", ".mpress2", ".vmp0", ".vmp1"}

SECTION_EXECUTE = 0x20000000
SECTION_WRITE = 0x80000000
SECURITY_DIRECTORY = 4


def _base_api_name(name: str) -> str:
    """Remove the ANSI (A) or Unicode (W) suffix from a Windows API name."""
    if name.endswith(("A", "W")) and name[:-1] in WATCHED_APIS:
        return name[:-1]
    return name


def _read_imports(pe: pefile.PE) -> dict[str, list[str]]:
    """Return {library name: [function names]}."""
    imports: dict[str, list[str]] = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        library = truncate(entry.dll.decode("ascii", errors="replace"), 100)
        functions = [
            item.name.decode("ascii", errors="replace")
            for item in entry.imports
            if item.name
        ]
        imports.setdefault(library, []).extend(functions)
    return imports


def _check_sections(pe: pefile.PE, hits: dict[str, list[str]]) -> list[dict[str, object]]:
    """Inspect every section and return a summary table."""
    table = []
    for section in pe.sections:
        name = section.Name.rstrip(b"\x00").decode("ascii", errors="replace")
        name = truncate(name, 20)
        entropy = section.get_entropy()
        executable = bool(section.Characteristics & SECTION_EXECUTE)
        writable = bool(section.Characteristics & SECTION_WRITE)

        table.append({
            "name": name,
            "virtual_size": section.Misc_VirtualSize,
            "raw_size": section.SizeOfRawData,
            "entropy": round(entropy, 2),
            "executable": executable,
            "writable": writable,
        })

        if entropy > HIGH_ENTROPY_THRESHOLD and section.SizeOfRawData >= 1024:
            hits.setdefault("PE-ENTROPY", []).append(f"{name}: entropy {entropy:.2f}")
        if name.lower() in PACKER_SECTIONS:
            hits.setdefault("PE-PACKER", []).append(name)
        if executable and writable:
            hits.setdefault("PE-WX-SECTION", []).append(name)
    return table


def _analyse_pe(pe: pefile.PE, output: AnalyzerOutput, hits: dict[str, list[str]]) -> None:
    """Fill the output from a successfully opened PE file."""
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
    )
    imports = _read_imports(pe)
    functions = {_base_api_name(name) for names in imports.values() for name in names}

    for rule_id, watched in API_GROUPS.items():
        found = sorted(functions & watched)
        if not found:
            continue
        if rule_id == "PE-INJECTION" and len(found) < 2:
            rule_id = "PE-MEMORY"
        hits.setdefault(rule_id, []).extend(found)

    output.details["sections"] = _check_sections(pe, hits)
    output.details["imports"] = {
        library: names[:100] for library, names in list(imports.items())[:100]
    }

    entry_point = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    if entry_point and pe.get_section_by_rva(entry_point) is None:
        hits["PE-ENTRY-POINT"] = [f"Entry point 0x{entry_point:X}"]

    timestamp = pe.FILE_HEADER.TimeDateStamp
    compiled = datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
    output.details["compile_time"] = compiled
    if timestamp > time.time() + 86400:
        hits["PE-TIMESTAMP"] = [compiled]

    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    signed = len(directories) > SECURITY_DIRECTORY and directories[SECURITY_DIRECTORY].Size > 0
    output.details["has_embedded_signature"] = signed
    output.details["signature_note"] = "Signature presence only; it is not verified."
    if not signed:
        hits["PE-UNSIGNED"] = ["Security directory is empty"]

    output.details["machine"] = pefile.MACHINE_TYPE.get(
        pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine)
    )
    output.details["is_dll"] = pe.is_dll()
    output.details["parser_warnings"] = [truncate(item) for item in pe.get_warnings()[:10]]


def analyze(data: bytes) -> AnalyzerOutput:
    """Analyse an EXE or DLL without executing it."""
    output = AnalyzerOutput()
    hits: dict[str, list[str]] = {}
    output.details["overall_entropy"] = round(shannon_entropy(data), 2)

    pe = None
    try:
        pe = pefile.PE(data=data, fast_load=True)
        _analyse_pe(pe, output, hits)
    except Exception as error:  # Malformed headers can raise many types
        logger.warning("PE parsing failed: %s", type(error).__name__)
        output.errors.append(f"The PE structure is invalid ({type(error).__name__}).")
        output.incomplete = True
    finally:
        if pe is not None:
            pe.close()

    for rule_id, evidence in hits.items():
        output.findings.append(make_finding(rule_id, *RULES[rule_id], evidence))

    printable = re.sub(rb"[^\x20-\x7e]+", b" ", data[:MAX_TEXT_SCAN_BYTES])
    output.findings.extend(url_findings(extract_urls(printable.decode("ascii"))))
    return output