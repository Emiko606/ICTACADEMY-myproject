"""Static analysis of Python source code.

The code is parsed into a syntax tree. It is never compiled for execution,
executed or imported.
"""

import ast
import re
import warnings

from analyzers.common import extract_urls, find_encoded_strings, make_finding, url_findings
from core.config import MAX_TEXT_SCAN_BYTES
from core.file_identifier import decode_text
from core.models import AnalyzerOutput, Severity

# rule_id: (title, description, severity, category, recommendation)
RULES = {
    "PY-DYNAMIC-EXEC": (
        "Dynamic code execution",
        "eval, exec or compile can run code built while the program runs.",
        Severity.MEDIUM, "execution",
        "Check where the executed text comes from.",
    ),
    "PY-ENCODED-EXEC": (
        "Execution of decoded content",
        "Decoded or decompressed data is executed, which can hide behaviour.",
        Severity.HIGH, "obfuscation",
        "Decode the content in an isolated lab and review it. Do not run it.",
    ),
    "PY-SHELL": (
        "Shell command execution",
        "The code can run commands through the operating system shell.",
        Severity.HIGH, "execution",
        "Review every command and whether user input can reach it.",
    ),
    "PY-PROCESS": (
        "Process creation",
        "The code can start other programs.",
        Severity.LOW, "execution",
        "Confirm that the launched programs are expected.",
    ),
    "PY-DESERIALIZE": (
        "Unsafe deserialization",
        "Loading pickle, marshal or unsafe YAML data can run code.",
        Severity.MEDIUM, "execution",
        "Only deserialize trusted data, or use JSON.",
    ),
    "PY-DYNAMIC-IMPORT": (
        "Dynamic import",
        "Modules are selected while the program runs.",
        Severity.LOW, "obfuscation",
        "Check which modules can be loaded.",
    ),
    "PY-DECODE": (
        "Data decoding",
        "The code decodes or decompresses data. This is often legitimate.",
        Severity.LOW, "obfuscation", "",
    ),
    "PY-CHAR-BUILD": (
        "Strings built from character codes",
        "Many chr() calls can be used to hide text.",
        Severity.MEDIUM, "obfuscation",
        "Reconstruct the hidden strings by hand and review them.",
    ),
    "PY-ENCODED-STRING": (
        "Long encoded strings",
        "Large encoded strings may conceal code or data.",
        Severity.MEDIUM, "obfuscation",
        "Identify what the encoded strings contain.",
    ),
    "PY-NETWORK": (
        "Network capability",
        "The code imports modules that communicate over a network.",
        Severity.LOW, "network",
        "Verify which servers the program contacts.",
    ),
    "PY-SENSITIVE-IMPORT": (
        "Sensitive system modules",
        "Modules that access low-level system features or input devices.",
        Severity.LOW, "system",
        "Confirm that this system access is required.",
    ),
    "PY-REVERSE-SHELL": (
        "Possible remote shell pattern",
        "Sockets are combined with shell or stream redirection functions.",
        Severity.HIGH, "network",
        "Do not run the file. Have the networking code reviewed.",
    ),
}

NETWORK_MODULES = {
    "socket", "requests", "urllib", "http", "ftplib", "smtplib",
    "telnetlib", "paramiko", "httpx", "aiohttp",
}
SENSITIVE_MODULES = {"ctypes", "winreg", "pynput", "keyboard", "win32api", "win32con"}
DYNAMIC_EXEC = {"eval", "exec"}
DECODERS = {
    "base64.b64decode", "base64.b32decode", "base64.b16decode",
    "base64.b85decode", "base64.a85decode", "base64.urlsafe_b64decode",
    "base64.decodebytes", "binascii.unhexlify", "binascii.a2b_base64",
    "bytes.fromhex", "codecs.decode", "zlib.decompress", "gzip.decompress",
    "bz2.decompress", "lzma.decompress", "marshal.loads",
}
DESERIALIZERS = {
    "pickle.load", "pickle.loads", "marshal.load", "marshal.loads",
    "dill.load", "dill.loads", "yaml.unsafe_load",
}
SHELL_CALLS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}
CHR_CALL_THRESHOLD = 10

# Used only when the file cannot be parsed (for example Python 2 code)
FALLBACK_PATTERNS = {
    "PY-DYNAMIC-EXEC": r"(?<![\w.])(?:eval|exec)\s*\(",
    "PY-SHELL": r"\bos\.(?:system|popen)\s*\(|shell\s*=\s*True",
    "PY-DESERIALIZE": r"\b(?:pickle|marshal)\.loads?\s*\(",
}


def _collect_imports(tree: ast.AST) -> tuple[dict[str, str], set[str]]:
    """Return import aliases and the set of imported top-level modules."""
    aliases: dict[str, str] = {}
    modules: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                top_name = item.name.split(".")[0]
                modules.add(top_name)
                if item.asname:
                    aliases[item.asname] = item.name
                else:
                    aliases[top_name] = top_name
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            modules.add(node.module.split(".")[0])
            for item in node.names:
                aliases[item.asname or item.name] = f"{node.module}.{item.name}"

    return aliases, modules


def _call_name(node: ast.expr, aliases: dict[str, str]) -> str:
    """Resolve a called expression to a name such as 'os.system'."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value

    base = ""
    if isinstance(node, ast.Name):
        base = aliases.get(node.id, node.id)
    elif (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "__import__"
        and node.args
        and isinstance(node.args[0], ast.Constant)
    ):
        base = str(node.args[0].value)  # __import__("os").system(...)

    name = ".".join([base, *reversed(parts)])
    return name.removeprefix("builtins.")


def _contains_decoder(call: ast.Call, aliases: dict[str, str]) -> bool:
    """Check whether a call's arguments decode or decompress data."""
    arguments = [*call.args, *(keyword.value for keyword in call.keywords)]
    return any(
        isinstance(node, ast.Call) and _call_name(node.func, aliases) in DECODERS
        for argument in arguments
        for node in ast.walk(argument)
    )


def _classify_call(call: ast.Call, name: str, aliases: dict[str, str]) -> list[str]:
    """Return the rule IDs triggered by one function call."""
    if name in DYNAMIC_EXEC:
        # Report only the stronger rule to avoid scoring the same call twice
        return ["PY-ENCODED-EXEC" if _contains_decoder(call, aliases) else "PY-DYNAMIC-EXEC"]

    if name in SHELL_CALLS:
        return ["PY-SHELL"]

    if name.startswith("subprocess."):
        uses_shell = any(
            keyword.arg == "shell"
            and isinstance(keyword.value, ast.Constant)
            and bool(keyword.value.value)
            for keyword in call.keywords
        )
        return ["PY-SHELL" if uses_shell else "PY-PROCESS"]

    if name.startswith(("os.exec", "os.spawn")) or name == "os.startfile":
        return ["PY-PROCESS"]

    rules = []
    if name in DESERIALIZERS:
        rules.append("PY-DESERIALIZE")
    if name == "yaml.load":
        options = [*call.args[1:], *(keyword.value for keyword in call.keywords)]
        if not any("SafeLoader" in ast.dump(option) for option in options):
            rules.append("PY-DESERIALIZE")
    if name in DECODERS:
        rules.append("PY-DECODE")
    if name in {"__import__", "importlib.import_module"}:
        rules.append("PY-DYNAMIC-IMPORT")
    return rules


def _analyse_tree(tree: ast.AST) -> tuple[dict[str, list[str]], dict[str, object]]:
    """Walk the syntax tree and collect evidence for each rule."""
    aliases, modules = _collect_imports(tree)
    hits: dict[str, list[str]] = {}
    chr_calls = 0
    calls_dup2 = False
    function_count = 0

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function_count += 1
        if not isinstance(node, ast.Call):
            continue

        name = _call_name(node.func, aliases)
        chr_calls += name == "chr"
        calls_dup2 = calls_dup2 or name in {"os.dup2", "pty.spawn"}
        for rule_id in _classify_call(node, name, aliases):
            hits.setdefault(rule_id, []).append(f"Line {node.lineno}: {name}()")

    for rule_id, watched in (
        ("PY-NETWORK", NETWORK_MODULES),
        ("PY-SENSITIVE-IMPORT", SENSITIVE_MODULES),
    ):
        found = sorted(modules & watched)
        if found:
            hits[rule_id] = [f"import {module}" for module in found]

    if chr_calls >= CHR_CALL_THRESHOLD:
        hits["PY-CHAR-BUILD"] = [f"{chr_calls} chr() calls"]

    if "socket" in modules and (calls_dup2 or "PY-SHELL" in hits):
        hits["PY-REVERSE-SHELL"] = ["socket used with shell or stream redirection"]

    details = {"imports": sorted(modules), "function_count": function_count}
    return hits, details


def analyze(data: bytes) -> AnalyzerOutput:
    """Analyse Python source code without running it."""
    output = AnalyzerOutput()
    text = decode_text(data[:MAX_TEXT_SCAN_BYTES])

    if text is None:
        output.errors.append("The file is not readable text.")
        output.incomplete = True
        return output

    if len(data) > MAX_TEXT_SCAN_BYTES:
        output.errors.append("Only the first part of this large file was analysed.")
        output.incomplete = True

    hits: dict[str, list[str]] = {}
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(text)
        hits, details = _analyse_tree(tree)
        output.details.update(details)
        output.details["parsed"] = True
    except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
        output.errors.append(
            f"Python parsing failed ({type(error).__name__}); basic text checks were used."
        )
        output.incomplete = True
        output.details["parsed"] = False
        for rule_id, pattern in FALLBACK_PATTERNS.items():
            matches = [match.group() for match in re.finditer(pattern, text)]
            if matches:
                hits[rule_id] = matches

    encoded = find_encoded_strings(text)
    if encoded:
        hits["PY-ENCODED-STRING"] = encoded

    for rule_id, evidence in hits.items():
        output.findings.append(make_finding(rule_id, *RULES[rule_id], evidence))

    output.findings.extend(url_findings(extract_urls(text)))
    output.details["line_count"] = len(text.splitlines())
    return output