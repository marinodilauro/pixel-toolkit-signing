"""Verify the signed development APK against the protected channel certificate."""

import argparse
import re
import subprocess
from pathlib import Path

PACKAGES = {"standard": "com.pixeltoolkit.app", "native": "com.pixeltoolkit.app.nativespike"}


def certificate_pin(value: str) -> str:
    if re.fullmatch(r"[0-9a-fA-F]{64}", value) is None:
        raise SystemExit("Set PTK_DEV_CERT_SHA256 to the expected 64-digit public certificate digest.")
    return value.lower()


def verify_identity(build_tools: Path, apk: Path, profile: str, version: int) -> None:
    badging = subprocess.check_output([build_tools / "aapt2", "dump", "badging", apk], text=True)
    package = re.search(r"^package: name='([^']+)' versionCode='([0-9]+)'", badging, re.MULTILINE)
    expected = (PACKAGES[profile], str(version))
    if package is None or package.groups() != expected:
        raise SystemExit(f"Unexpected identity for {profile}. Expected {expected[0]} versionCode {version}.")
    manifest = subprocess.check_output(
        [build_tools / "aapt2", "dump", "xmltree", apk, "--file", "AndroidManifest.xml"], text=True
    )
    if re.search(r"android:versionCodeMajor\(", manifest):
        raise SystemExit("Development APKs must use the channel's single versionCode field.")


def verify(build_tools: Path, apk: Path, profile: str, version: int, expected_signer: str) -> None:
    expected_signer = certificate_pin(expected_signer)
    verify_identity(build_tools, apk, profile, version)
    certificates = subprocess.check_output(
        [build_tools / "apksigner", "verify", "--print-certs", apk], text=True
    )
    signers = re.findall(
        r"^Signer #\d+ certificate SHA-256 digest: ([0-9a-f]{64})$", certificates, re.IGNORECASE | re.MULTILINE
    )
    if [signer.lower() for signer in signers] != [expected_signer]:
        raise SystemExit(f"Expected exactly one verified signer matching {expected_signer} for {PACKAGES[profile]}.")
    print(f"{PACKAGES[profile]} versionCode {version}, certificate SHA-256 {expected_signer}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=PACKAGES)
    parser.add_argument("build_tools", type=Path)
    parser.add_argument("apk", type=Path)
    parser.add_argument("version", type=int)
    parser.add_argument("certificate_sha256")
    verify_args = parser.parse_args()
    verify(verify_args.build_tools, verify_args.apk, verify_args.profile, verify_args.version,
           verify_args.certificate_sha256)
