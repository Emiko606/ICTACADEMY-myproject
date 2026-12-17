"""Static analysis of PDF documents using pypdf.

The document's object tree is inspected. Scripts and actions are never run,
embedded files are never extracted and links are never visited.
"""

import io
from typing import Any

from pypdf import PdfReader
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, StreamObject

from analyzers.common import extract_urls, make_finding, url_findings
from analyzers.javascript_analyzer import scan_javascript
from core.config import MAX_PDF_OBJECTS, MAX_PDF_PAGES, MAX_TEXT_SCAN_BYTES
from core.models import AnalyzerOutput, Severity
from utils.helpers import get_logger, truncate

logger = get_logger("pdf")

# rule_id: (title, description, severity, category, recommendation)
RULES = {
    "PDF-JAVASCRIPT": (
        "Embedded JavaScript",
        "The document contains JavaScript. Some forms use it legitimately.",
        Severity.MEDIUM, "active-content",
        "Disable JavaScript in your PDF reader.",
    ),
    "PDF-JS-RISKY": (
        "Risky JavaScript behaviour",
        "Embedded JavaScript uses dynamic execution or obfuscation.",
        Severity.HIGH, "active-content",
        "Do not open the document in a JavaScript-enabled reader.",
    ),
    "PDF-AUTO-ACTION": (
        "Automatic action",
        "An action can start when the document or a page is opened.",
        Severity.MEDIUM, "active-content",
        "Open only in a reader that blocks automatic actions.",
    ),
    "PDF-LAUNCH": (
        "Launch action",
        "The document can ask the reader to start a program or file.",
        Severity.CRITICAL, "execution",
        "Never allow the document to launch anything.",
    ),
    "PDF-EMBEDDED": (
        "Embedded files",
        "Other files are attached inside the document.",
        Severity.MEDIUM, "content",
        "Do not open attachments without scanning them separately.",
    ),
    "PDF-REMOTE": (
        "Form submission or remote document",
        "The document can send form data or open another document.",
        Severity.MEDIUM, "network",
        "Do not enter private information into this document.",
    ),
    "PDF-RICH-CONTENT": (
        "Rich media or XFA content",
        "Complex content types increase the reader's attack surface.",
        Severity.LOW, "content",
        "Keep your PDF reader updated.",
    ),
    "PDF-ENCRYPTED": (
        "Encrypted document",
        "Encryption can prevent security tools from inspecting content.",
        Severity.LOW, "content",
        "Be cautious if the password arrived with the file.",
    ),
}

ACTION_RULES = {
    "/Launch": "PDF-LAUNCH",
    "/SubmitForm": "PDF-REMOTE",
    "/ImportData": "PDF-REMOTE",
    "/GoToR": "PDF-REMOTE",
    "/GoToE": "PDF-EMBEDDED",
}

# Used only when the structure cannot be parsed
RAW_MARKERS = {
    b"/JavaScript": "PDF-JAVASCRIPT",
    b"/OpenAction": "PDF-AUTO-ACTION",
    b"/Launch": "PDF-LAUNCH",
    b"/EmbeddedFile": "PDF-EMBEDDED",
}


def _resolve(value: Any) -> Any:
    """Follow an indirect reference; return None if it is broken."""
    try:
        return value.get_object() if isinstance(value, IndirectObject) else value
    except Exception:
        return None


def _script_text(value: Any) -> str:
    """Return the JavaScript source held in a string or stream."""
    value = _resolve(value)
    try:
        if isinstance(value, StreamObject):
            return value.get_data()[:MAX_TEXT_SCAN_BYTES].decode("latin-1")
        if isinstance(value, bytes):
            return value[:MAX_TEXT_SCAN_BYTES].decode("latin-1")
        return str(value or "")[:MAX_TEXT_SCAN_BYTES]
    except Exception:
        return ""


def _inspect_dictionary(
    node: DictionaryObject, hits: dict[str, list[str]], urls: list[str], scripts: list[str]
) -> None:
    """Check one PDF dictionary for security indicators."""

    def add(rule_id: str, evidence: str) -> None:
        hits.setdefault(rule_id, []).append(evidence)

    action = str(_resolve(node.get("/S")) or "")

    if action == "/JavaScript" or "/JS" in node:
        add("PDF-JAVASCRIPT", "JavaScript action")
        script = _script_text(node.get("/JS"))
        if script:
            scripts.append(script)
    if action in ACTION_RULES:
        add(ACTION_RULES[action], f"{action} action")

    if "/OpenAction" in node:
        target = _resolve(node.get("/OpenAction"))
        # A plain page destination (or /GoTo) is normal and is ignored
        if isinstance(target, DictionaryObject) and _resolve(target.get("/S")) != "/GoTo":
            add("PDF-AUTO-ACTION", "/OpenAction")
    if "/AA" in node:
        add("PDF-AUTO-ACTION", "/AA additional actions")

    if "/EmbeddedFiles" in node or "/EF" in node:
        name = _resolve(node.get("/UF") or node.get("/F"))
        add("PDF-EMBEDDED", f"Attachment: {name}" if name else "Embedded file entry")

    if "/XFA" in node:
        add("PDF-RICH-CONTENT", "XFA form")
    if _resolve(node.get("/Subtype")) == "/RichMedia":
        add("PDF-RICH-CONTENT", "RichMedia annotation")

    uri = _resolve(node.get("/URI"))
    if isinstance(uri, (str, bytes)):
        text = uri.decode("latin-1") if isinstance(uri, bytes) else uri
        urls.extend(extract_urls(text))


def _walk_document(
    reader: PdfReader, output: AnalyzerOutput,
    hits: dict[str, list[str]], urls: list[str], scripts: list[str],
) -> None:
    """Visit every reachable object without recursion and with a fixed limit."""
    stack: list[Any] = [reader.trailer]
    visited: set[tuple[int, int]] = set()
    steps = 0

    while stack:
        node = stack.pop()
        steps += 1
        if steps > MAX_PDF_OBJECTS * 20 or len(visited) > MAX_PDF_OBJECTS:
            output.errors.append("The PDF has too many objects to inspect completely.")
            output.incomplete = True
            break

        if isinstance(node, IndirectObject):
            key = (node.idnum, node.generation)
            if key in visited:
                continue
            visited.add(key)
            node = _resolve(node)
            if node is None:
                output.incomplete = True
                continue

        if isinstance(node, DictionaryObject):
            _inspect_dictionary(node, hits, urls, scripts)
            stack.extend(node.values())
        elif isinstance(node, ArrayObject):
            stack.extend(node)

    output.details["objects_inspected"] = len(visited)


def analyze(data: bytes) -> AnalyzerOutput:
    """Analyse a PDF without rendering or executing it."""
    output = AnalyzerOutput()
    hits: dict[str, list[str]] = {}
    urls: list[str] = []
    scripts: list[str] = []

    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            hits["PDF-ENCRYPTED"] = ["The document uses encryption"]
            if not reader.decrypt(""):
                raise ValueError("A password is required")

        _walk_document(reader, output, hits, urls, scripts)

        page_count = len(reader.pages)
        output.details["page_count"] = page_count
        output.details["large_document"] = page_count > MAX_PDF_PAGES
        for key, value in (reader.metadata or {}).items():
            output.details[f"metadata {key.lstrip('/')}"] = truncate(str(_resolve(value)))
    except Exception as error:  # pypdf raises many types for malformed files
        logger.warning("PDF parsing failed: %s", type(error).__name__)
        output.errors.append(
            f"The PDF could not be fully parsed ({type(error).__name__})."
        )
        output.incomplete = True
        for marker, rule_id in RAW_MARKERS.items():
            if marker in data:
                hits.setdefault(rule_id, []).append(f"Raw marker {marker.decode()}")

    for script in scripts:
        for rule_id, evidence in scan_javascript(script).items():
            if rule_id in {"JS-DYNAMIC-EXEC", "JS-ENCODED-EXEC", "JS-OBFUSCATION"}:
                hits.setdefault("PDF-JS-RISKY", []).extend(evidence)
        urls.extend(extract_urls(script))

    for rule_id, evidence in hits.items():
        output.findings.append(make_finding(rule_id, *RULES[rule_id], evidence))
    output.findings.extend(url_findings(dict.fromkeys(urls)))
    return output