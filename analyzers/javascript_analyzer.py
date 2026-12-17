"""Static analysis of JavaScript source code using text patterns.

The code is only searched as text. It is never executed. Pattern matching
cannot fully understand JavaScript, so matches in comments are possible.
"""

import bisect
import re
from itertools import islice

from analyzers.common import extract_urls, find_encoded_strings, make_finding, url_findings
from core.config import MAX_EVIDENCE_ITEMS, MAX_TEXT_SCAN_BYTES
from core.file_identifier import decode_text
from core.models import AnalyzerOutput, Severity

# rule_id: (title, description, severity, category, recommendation)
RULES = {
    "JS-DYNAMIC-EXEC": (
        "Dynamic code execution",
        "eval, the Function constructor or string timers run text as code.",
        Severity.MEDIUM, "execution",
        "Check where the executed text comes from.",
    ),
    "JS-ENCODED-EXEC": (
        "Execution of decoded content",
        "Decoded data is executed directly, a common obfuscation technique.",
        Severity.HIGH, "obfuscation",
        "Decode the content in an isolated lab. Do not run it.",
    ),
    "JS-SYSTEM-ACCESS": (
        "Operating system access",
        "Windows scripting objects or Node.js process modules are referenced.",
        Severity.HIGH, "system",
        "Do not run the script until its system commands are reviewed.",
    ),
    "JS-DOM-INJECTION": (
        "Dynamic HTML injection",
        "Writing raw HTML into a page can introduce unwanted scripts.",
        Severity.LOW, "dom",
        "Confirm that inserted HTML is trusted or sanitised.",
    ),
    "JS-DATA-ACCESS": (
        "Access to browser data or input",
        "The script reads cookies, web storage, clipboard data or key presses.",
        Severity.LOW, "privacy",
        "Verify why the script needs this data.",
    ),
    "JS-NETWORK": (
        "Network operations",
        "The script can send or receive data.",
        Severity.LOW, "network",
        "Verify which servers the script contacts.",
    ),
    "JS-EXFILTRATION": (
        "Possible data exfiltration",
        "Cookie or keyboard access appears together with network operations.",
        Severity.HIGH, "privacy",
        "Check whether private data is sent to an external server.",
    ),
    "JS-CHAR-BUILD": (
        "Strings built from character codes",
        "Character code conversion can hide text.",
        Severity.LOW, "obfuscation", "",
    ),
    "JS-OBFUSCATION": (
        "Obfuscated code",
        "Machine-generated names or dense escape sequences were found.",
        Severity.MEDIUM, "obfuscation",
        "Treat obfuscated scripts with caution and request the original source.",
    ),
    "JS-ENCODED-STRING": (
        "Long encoded strings",
        "Large encoded strings may conceal code or data.",
        Severity.MEDIUM, "obfuscation",
        "Identify what the encoded strings contain.",
    ),
}

GLOBAL_PREFIX = r"(?<![\w.$])(?:(?:window|globalThis|self)\.)?"

PATTERNS: dict[str, tuple[str, ...]] = {
    "JS-ENCODED-EXEC": (
        GLOBAL_PREFIX + r"(?:eval|Function)\s*\(\s*"
        r"(?:window\.)?(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(",
    ),
    "JS-DYNAMIC-EXEC": (
        GLOBAL_PREFIX + r"eval\s*\(",
        GLOBAL_PREFIX + r"Function\s*\(",
        r"\bset(?:Timeout|Interval)\s*\(\s*[\"'`]",
    ),
    "JS-SYSTEM-ACCESS": (
        r"\bActiveXObject\b",
        r"\bWScript\.\w+",
        r"[\"'](?:node:)?child_process[\"']",
        r"\bShell\.Application\b",
    ),
    "JS-DOM-INJECTION": (
        r"\bdocument\.write(?:ln)?\s*\(",
        r"\.(?:inner|outer)HTML\s*\+?=(?!=)",
        r"\.insertAdjacentHTML\s*\(",
    ),
    "JS-DATA-ACCESS": (
        r"\bdocument\.cookie\b",
        r"\b(?:localStorage|sessionStorage)\b",
        r"\bnavigator\.clipboard\b",
        r"[\"'](?:keydown|keypress|keyup)[\"']",
        r"\.onkey(?:down|press|up)\b",
    ),
    "JS-NETWORK": (
        r"\bfetch\s*\(",
        r"\bXMLHttpRequest\b",
        r"\bnew\s+WebSocket\s*\(",
        r"\bnavigator\.sendBeacon\s*\(",
        r"\baxios\b",
        r"\brequire\s*\(\s*[\"'](?:node:)?(?:https?|net|dgram)[\"']\s*\)",
    ),
    "JS-CHAR-BUILD": (
        r"\bString\.fromCharCode\s*\(",
        r"\.charCodeAt\s*\(",
    ),
    "JS-OBFUSCATION": (
        r"\b_0x[0-9a-fA-F]{4,}\b",
        r"(?:\\u[0-9a-fA-F]{4}){10,}",
    ),
}

# Access to these, combined with networking, suggests possible data theft
SENSITIVE_ACCESS = re.compile(r"document\.cookie|[\"']key(?:down|press|up)[\"']|\.onkey")


def scan_javascript(text: str) -> dict[str, list[str]]:
    """Return evidence for every JavaScript rule that matches the text."""
    newlines = [match.start() for match in re.finditer("\n", text)]
    hits: dict[str, list[str]] = {}
    encoded_positions: set[int] = set()

    # JS-ENCODED-EXEC comes first so the same call is not reported twice
    for rule_id, patterns in PATTERNS.items():
        evidence: list[str] = []
        for pattern in patterns:
            matches = (
                match for match in re.finditer(pattern, text)
                if not (rule_id == "JS-DYNAMIC-EXEC" and match.start() in encoded_positions)
            )
            for match in islice(matches, MAX_EVIDENCE_ITEMS):
                if rule_id == "JS-ENCODED-EXEC":
                    encoded_positions.add(match.start())
                line = bisect.bisect_left(newlines, match.start()) + 1
                evidence.append(f"Line {line}: {match.group()[:80]}")
        if evidence:
            hits[rule_id] = evidence

    if "JS-NETWORK" in hits and SENSITIVE_ACCESS.search(text):
        hits["JS-EXFILTRATION"] = ["Sensitive data access and network calls in one file"]

    encoded = find_encoded_strings(text)
    if encoded:
        hits["JS-ENCODED-STRING"] = encoded

    return hits


def analyze(data: bytes) -> AnalyzerOutput:
    """Analyse JavaScript source code without running it."""
    output = AnalyzerOutput()
    text = decode_text(data[:MAX_TEXT_SCAN_BYTES])

    if text is None:
        output.errors.append("The file is not readable text.")
        output.incomplete = True
        return output

    if len(data) > MAX_TEXT_SCAN_BYTES:
        output.errors.append("Only the first part of this large file was analysed.")
        output.incomplete = True

    for rule_id, evidence in scan_javascript(text).items():
        output.findings.append(make_finding(rule_id, *RULES[rule_id], evidence))

    output.findings.extend(url_findings(extract_urls(text)))

    lines = text.splitlines()
    longest_line = max((len(line) for line in lines), default=0)
    output.details = {
        "line_count": len(lines),
        "longest_line_length": longest_line,
        "possibly_minified": longest_line > 1000,
    }
    return output