"""Generate a machine-readable JSON report."""

import json

from core.config import APP_NAME, APP_VERSION, DISCLAIMER
from core.models import ScanResult


def generate_json_report(result: ScanResult) -> bytes:
    """Return the scan result as UTF-8 encoded JSON."""
    report = {
        "tool": {"name": APP_NAME, "version": APP_VERSION},
        "disclaimer": DISCLAIMER,
        "result": result.to_dict(),
    }
    # default=str covers any unusual value returned by a file parser
    text = json.dumps(report, indent=2, ensure_ascii=False, default=str)
    return text.encode("utf-8", errors="replace")