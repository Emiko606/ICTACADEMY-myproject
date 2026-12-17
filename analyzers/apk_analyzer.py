"""Static analysis of Android APK files.

Androguard decodes the manifest. DEX code is only searched as bytes.
The application is never installed or executed.
"""

import io
import zipfile

from androguard.core.apk import APK
from loguru import logger as loguru_logger

from analyzers.common import extract_urls, make_finding, url_findings
from core.config import (
    MAX_ARCHIVE_ENTRY_SIZE,
    MAX_ARCHIVE_TOTAL_SIZE,
    MAX_COMPRESSION_RATIO,
    MIN_SIZE_FOR_RATIO_CHECK,
)
from core.models import AnalyzerOutput, Severity
from utils.helpers import get_logger, truncate
from utils.validators import is_unsafe_archive_path

loguru_logger.disable("androguard")  # Androguard is very verbose by default
logger = get_logger("apk")

# APKs normally hold far more files than ordinary ZIP archives
MAX_APK_ENTRIES = 20_000
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

# rule_id: (title, description, severity, category, recommendation)
RULES = {
    "APK-TRAVERSAL": (
        "Path traversal entry",
        "An entry name could write outside the extraction folder.",
        Severity.CRITICAL, "archive-path",
        "Do not extract or install this package.",
    ),
    "APK-RATIO": (
        "Extreme compression ratio",
        "A very high ratio can indicate a decompression bomb.",
        Severity.HIGH, "archive-bomb",
        "Do not extract this package on an important system.",
    ),
    "APK-SMS": (
        "SMS permissions",
        "The app can read, receive or send text messages.",
        Severity.HIGH, "permissions",
        "Install only if the app clearly needs SMS access.",
    ),
    "APK-PRIVACY": (
        "Sensitive data permissions",
        "The app can access private data or sensors.",
        Severity.MEDIUM, "permissions",
        "Check that each permission matches the app's purpose.",
    ),
    "APK-CONTROL": (
        "Powerful system permissions",
        "The app can draw over other apps, install packages or start at boot.",
        Severity.MEDIUM, "permissions",
        "Grant these permissions only to trusted apps.",
    ),
    "APK-PRIVILEGED-SERVICE": (
        "Accessibility or device admin component",
        "These features give an app extensive control of the device.",
        Severity.HIGH, "components",
        "Do not enable these features for an untrusted app.",
    ),
    "APK-EXPORTED": (
        "Unprotected exported components",
        "Other apps may be able to use these components.",
        Severity.LOW, "components", "",
    ),
    "APK-DEBUGGABLE": (
        "Debuggable application",
        "Release apps should not allow debugging.",
        Severity.MEDIUM, "configuration",
        "Use a properly built release version.",
    ),
    "APK-CLEARTEXT": (
        "Cleartext traffic allowed",
        "The app permits unencrypted network connections.",
        Severity.LOW, "configuration", "",
    ),
    "APK-DYNAMIC-LOADING": (
        "Dynamic code loading",
        "The app references classes that load code while running.",
        Severity.MEDIUM, "code",
        "Find out what code is loaded and where it comes from.",
    ),
    "APK-COMMAND": (
        "Command execution or root references",
        "The code references shell execution classes or the su binary.",
        Severity.MEDIUM, "code",
        "Have the app reviewed before installing it.",
    ),
}

PERMISSION_GROUPS = {
    "APK-SMS": {"SEND_SMS", "RECEIVE_SMS", "READ_SMS", "RECEIVE_MMS"},
    "APK-PRIVACY": {
        "READ_CONTACTS", "READ_CALL_LOG", "RECORD_AUDIO", "CAMERA",
        "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION", "READ_PHONE_STATE",
    },
    "APK-CONTROL": {
        "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
        "RECEIVE_BOOT_COMPLETED", "QUERY_ALL_PACKAGES",
    },
}

DEX_MARKERS = {
    "APK-DYNAMIC-LOADING": (
        b"Ldalvik/system/DexClassLoader;",
        b"Ldalvik/system/InMemoryDexClassLoader;",
    ),
    "APK-COMMAND": (
        b"Ljava/lang/ProcessBuilder;",
        b"/system/bin/su",
        b"/system/xbin/su",
    ),
}


def _check_entries(
    infos: list[zipfile.ZipInfo], hits: dict[str, list[str]]
) -> None:
    """Check entry names and compression ratios."""
    for info in infos:
        if is_unsafe_archive_path(info.filename):
            hits.setdefault("APK-TRAVERSAL", []).append(info.filename)
        ratio = info.file_size / max(info.compress_size, 1)
        if info.file_size >= MIN_SIZE_FOR_RATIO_CHECK and ratio > MAX_COMPRESSION_RATIO:
            hits.setdefault("APK-RATIO", []).append(
                f"{info.filename} (ratio {ratio:.0f}:1)"
            )


def _scan_dex(
    archive: zipfile.ZipFile, output: AnalyzerOutput,
    hits: dict[str, list[str]], urls: list[str],
) -> None:
    """Search DEX files for indicator strings within strict size limits."""
    total_read = 0
    dex_count = 0

    for info in archive.infolist():
        if not info.filename.endswith(".dex"):
            continue
        too_large = info.file_size > MAX_ARCHIVE_ENTRY_SIZE
        if too_large or total_read + info.file_size > MAX_ARCHIVE_TOTAL_SIZE:
            output.errors.append(f"Skipped large code file: {truncate(info.filename, 80)}")
            output.incomplete = True
            continue
        try:
            with archive.open(info) as handle:
                content = handle.read(MAX_ARCHIVE_ENTRY_SIZE)
        except Exception:  # Encrypted, damaged or unsupported entries
            output.errors.append(f"Could not read {truncate(info.filename, 80)}.")
            output.incomplete = True
            continue

        total_read += len(content)
        dex_count += 1
        for rule_id, markers in DEX_MARKERS.items():
            for marker in markers:
                if marker in content:
                    hits.setdefault(rule_id, []).append(
                        f"{info.filename}: {marker.decode()}"
                    )
        urls.extend(extract_urls(content.decode("latin-1"))[:100])

    output.details["dex_files_inspected"] = dex_count


def _check_manifest(
    apk: APK, output: AnalyzerOutput, hits: dict[str, list[str]]
) -> None:
    """Inspect permissions, components and application settings."""
    permissions = sorted(set(apk.get_permissions()))
    for rule_id, watched in PERMISSION_GROUPS.items():
        found = [
            name for name in permissions
            if name.startswith("android.permission.")
            and name.rsplit(".", 1)[-1] in watched
        ]
        if found:
            hits[rule_id] = found

    root = apk.get_android_manifest_xml()
    application = root.find("application")
    if application is not None:
        if application.get(f"{ANDROID_NS}debuggable") == "true":
            hits["APK-DEBUGGABLE"] = ["android:debuggable=true"]
        if application.get(f"{ANDROID_NS}usesCleartextTraffic") == "true":
            hits["APK-CLEARTEXT"] = ["android:usesCleartextTraffic=true"]

        for component in application:
            name = str(component.get(f"{ANDROID_NS}name", "unnamed"))
            permission = str(component.get(f"{ANDROID_NS}permission", ""))
            if permission.endswith(("BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN")):
                hits.setdefault("APK-PRIVILEGED-SERVICE", []).append(name)

            is_launcher = any(
                category.get(f"{ANDROID_NS}name") == "android.intent.category.LAUNCHER"
                for category in component.iter("category")
            )
            exported = component.get(f"{ANDROID_NS}exported") == "true"
            if exported and not permission and not is_launcher:
                hits.setdefault("APK-EXPORTED", []).append(name)

    output.details.update({
        "package": truncate(str(apk.get_package())),
        "version_name": truncate(str(apk.get_androidversion_name())),
        "min_sdk": str(apk.get_min_sdk_version()),
        "target_sdk": str(apk.get_target_sdk_version()),
        "permissions": [truncate(name) for name in permissions[:200]],
        "activities": [truncate(name) for name in apk.get_activities()[:100]],
        "services": [truncate(name) for name in apk.get_services()[:100]],
        "receivers": [truncate(name) for name in apk.get_receivers()[:100]],
    })


def analyze(data: bytes) -> AnalyzerOutput:
    """Analyse an APK without installing or running it."""
    output = AnalyzerOutput()
    hits: dict[str, list[str]] = {}
    urls: list[str] = []
    safe_for_androguard = False

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            output.details["entry_count"] = len(infos)
            if len(infos) > MAX_APK_ENTRIES:
                output.errors.append("The APK has too many entries to inspect.")
                output.incomplete = True
            else:
                _check_entries(infos, hits)
                _scan_dex(archive, output, hits, urls)
                # Androguard loads these files, so check their sizes first.
                # Also require the manifest to actually be present — all() over
                # an empty generator would otherwise return True for a plain ZIP.
                has_manifest = any(
                    info.filename == "AndroidManifest.xml" for info in infos
                )
                safe_for_androguard = has_manifest and all(
                    info.file_size <= MAX_ARCHIVE_ENTRY_SIZE
                    for info in infos
                    if info.filename in {"AndroidManifest.xml", "resources.arsc"}
                )
    except Exception as error:  # Malformed archives can raise many types
        output.errors.append(f"The APK archive is damaged ({type(error).__name__}).")
        output.incomplete = True

    if safe_for_androguard:
        try:
            apk = APK(data, raw=True)
            if not apk.is_valid_APK():
                raise ValueError("Invalid manifest")
            _check_manifest(apk, output, hits)
        except Exception as error:  # Androguard raises many types
            logger.warning("APK manifest parsing failed: %s", type(error).__name__)
            output.errors.append("The Android manifest could not be parsed.")
            output.incomplete = True
    elif not output.incomplete:
        output.errors.append("Manifest analysis was skipped due to size limits.")
        output.incomplete = True

    for rule_id, evidence in hits.items():
        output.findings.append(make_finding(rule_id, *RULES[rule_id], evidence))
    output.findings.extend(url_findings(dict.fromkeys(urls)))
    return output