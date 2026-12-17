"""Checks shared by several analyzers: URLs, entropy and encoded strings."""

import ipaddress
import math
import re
from collections import Counter
from collections.abc import Iterable
from urllib.parse import urlsplit

from core.models import Finding, Severity
from utils.helpers import limit_evidence

URL_PATTERN = re.compile(r"(?:https?|ftp)://[^\s'\"<>\\`)\]}]{1,2000}", re.IGNORECASE)
BASE64_PATTERN = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{200,}={0,2}")
ESCAPED_HEX_PATTERN = re.compile(r"(?:\\x[0-9a-fA-F]{2}){40,}")

URL_SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "is.gd", "cutt.ly", "rb.gy"}


def make_finding(
    rule_id: str,
    title: str,
    description: str,
    severity: Severity,
    category: str,
    recommendation: str = "",
    evidence: Iterable[str] = (),
) -> Finding:
    """Create a Finding with cleaned and limited evidence."""
    return Finding(
        rule_id=rule_id,
        title=title,
        description=description,
        severity=severity,
        category=category,
        recommendation=recommendation,
        evidence=limit_evidence(evidence),
    )


def shannon_entropy(data: bytes) -> float:
    """Return the entropy of data in bits per byte (0.0 to 8.0).

    High values suggest compressed, encrypted or packed content.
    """
    if not data:
        return 0.0
    total = len(data)
    return -sum(
        (count / total) * math.log2(count / total) for count in Counter(data).values()
    )


def extract_urls(text: str) -> list[str]:
    """Return the unique URLs found in text, in order of appearance."""
    urls = (match.rstrip(".,;:") for match in URL_PATTERN.findall(text))
    return list(dict.fromkeys(urls))


def _suspicious_url_reason(url: str) -> str | None:
    """Explain why a URL looks suspicious, or return None."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return "malformed address"

    if not host:
        return None
    if parts.username:
        return "contains embedded user information"
    if host.endswith(".onion"):
        return "Tor hidden service"
    if host in URL_SHORTENERS:
        return "URL shortener hides the destination"
    if host.startswith("xn--") or ".xn--" in host:
        return "internationalised (punycode) domain"

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None  # An ordinary domain name
    if address.is_loopback or address.is_unspecified:
        return None
    return "uses a raw IP address"


def url_findings(urls: Iterable[str]) -> list[Finding]:
    """Create findings for a list of URLs. No URL is ever visited."""
    urls = list(urls)
    if not urls:
        return []

    suspicious = []
    for url in urls:
        reason = _suspicious_url_reason(url)
        if reason:
            suspicious.append(f"{url} ({reason})")

    findings = [
        make_finding(
            "URL-PRESENT",
            "URLs found",
            "The file references web addresses. This is common in normal files.",
            Severity.INFO,
            "network",
            evidence=urls,
        )
    ]
    if suspicious:
        findings.append(
            make_finding(
                "URL-SUSPICIOUS",
                "Suspicious URLs",
                "Some addresses are disguised or point directly to IP addresses.",
                Severity.MEDIUM,
                "network",
                "Do not visit these addresses. Check their reputation separately.",
                suspicious,
            )
        )
    return findings


def find_encoded_strings(text: str) -> list[str]:
    """Return previews of long Base64-like or hex-escaped strings."""
    previews = []
    for pattern in (BASE64_PATTERN, ESCAPED_HEX_PATTERN):
        for match in pattern.finditer(text):
            value = match.group()
            if len(set(value)) >= 10:  # Skip repetitive filler such as "AAAA"
                previews.append(f"{value[:60]}... ({len(value)} characters)")
            if len(previews) >= 10:
                return previews
    return previews