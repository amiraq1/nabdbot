#!/usr/bin/env python3
"""Validate security-sensitive properties of the assembled release APK."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from defusedxml import ElementTree as ET

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
TEST_SENTINELS = (
    b"provider-secret",
    b"private-refresh-token-value",
    b"signed-google-id-token-secret",
    b"access-token-secret",
    b"refresh-token-secret",
    b"security_floor_golden.json",
    b"test_public_key",
)
SENSITIVE_PATTERNS = {
    "PEM private key": re.compile(
        rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", re.IGNORECASE
    ),
    "Google API key": re.compile(rb"AIza[0-9A-Za-z_-]{30,}"),
    "GitHub token": re.compile(rb"gh[pousr]_[A-Za-z0-9]{30,}"),
    "AWS access key": re.compile(rb"AKIA[0-9A-Z]{16}"),
}


def fail(message: str) -> None:
    print(f"APK security check failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def fixture_sentinels() -> set[bytes]:
    """Collect distinctive key/signature values from checked-in test fixtures."""
    result = {value for value in TEST_SENTINELS}
    for fixture in Path("android/app/src/test/resources").rglob("*"):
        if not fixture.is_file():
            continue
        try:
            document = json.loads(fixture.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue

        def collect(value: object, key: str = "") -> None:
            if isinstance(value, dict):
                for child_key, child_value in value.items():
                    collect(child_value, str(child_key))
            elif isinstance(value, list):
                for child_value in value:
                    collect(child_value, key)
            elif isinstance(value, str) and re.search(
                r"key|secret|token|signature", key, re.IGNORECASE
            ):
                if len(value) >= 8:
                    result.add(value.encode("utf-8"))

        collect(document)
    return result


def main() -> None:
    if len(sys.argv) != 3:
        fail("usage: check_release_apk.py <release.apk> <printed-manifest.xml>")

    apk_path = Path(sys.argv[1])
    manifest_path = Path(sys.argv[2])
    if not apk_path.is_file() or apk_path.stat().st_size == 0:
        fail(f"release APK missing or empty: {apk_path}")

    try:
        application = ET.parse(manifest_path).getroot().find("application")
    except (OSError, ET.ParseError) as exc:
        fail(f"cannot parse APK manifest: {exc}")
    if application is None:
        fail("APK manifest has no application element")

    allow_backup = application.get(ANDROID_NS + "allowBackup", "true").lower()
    cleartext = application.get(ANDROID_NS + "usesCleartextTraffic", "true").lower()
    # Android's default for debuggable is false when the attribute is absent.
    debuggable = application.get(ANDROID_NS + "debuggable", "false").lower()
    if allow_backup != "false":
        fail(f"allowBackup must be false; found {allow_backup!r}")
    if cleartext != "false":
        fail(f"usesCleartextTraffic must be false; found {cleartext!r}")
    if debuggable != "false":
        fail(f"release APK must not be debuggable; found {debuggable!r}")

    sentinels = fixture_sentinels()
    test_path = re.compile(
        r"(?:^|/)(?:src/test|test|tests|testfixtures|fixtures?)(?:/|$)|"
        r"security_floor_golden",
        re.IGNORECASE,
    )
    try:
        with ZipFile(apk_path) as archive:
            corrupt_entry = archive.testzip()
            if corrupt_entry:
                fail(f"corrupt APK entry: {corrupt_entry}")
            for entry in archive.infolist():
                if entry.is_dir():
                    continue
                if test_path.search(entry.filename):
                    fail(f"test or fixture path packaged: {entry.filename}")
                content = archive.read(entry)
                for marker in sentinels:
                    if marker and marker in content:
                        fail(f"test-only key/fixture/secret value packaged in {entry.filename}")
                for description, pattern in SENSITIVE_PATTERNS.items():
                    if pattern.search(content):
                        fail(f"{description} material packaged in {entry.filename}")
    except BadZipFile as exc:
        fail(f"invalid APK archive: {exc}")

    print(
        "APK SECURITY SUMMARY: assembleRelease artifact verified; "
        "allowBackup=false; usesCleartextTraffic=false; debuggable=false; "
        "no test fixtures, test keys, or detected secret material packaged."
    )


if __name__ == "__main__":
    main()
