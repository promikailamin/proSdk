#!/usr/bin/env python3
import argparse
import re
import subprocess
import sys
import zipfile
from pathlib import Path

DEX_MARKERS = [
    b"com/google/android/material/button/MaterialButton",
    b"com/google/android/material/card/MaterialCardView",
    b"com/google/android/material/chip/Chip",
    b"com/google/android/material/floatingactionbutton/ExtendedFloatingActionButton",
    b"com/google/android/material/materialswitch/MaterialSwitch",
    b"com/google/android/material/snackbar/Snackbar",
    b"com/google/android/material/textfield/TextInputLayout",
    b"com/google/android/material/bottomnavigation/BottomNavigationView",
]

RES_MARKERS = [
    b"Theme.Material3",
    b"Widget.Material3.Button.TonalButton",
    b"Widget.Material3.Button.OutlinedButton",
    b"colorPrimary",
    b"colorOnSurface",
]


def run(cmd):
    return subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def fail(message):
    print(f"FAIL: {message}")
    sys.exit(1)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apk", required=True)
    parser.add_argument("--aapt2", required=True)
    parser.add_argument("--apksigner", required=True)
    parser.add_argument("--min-target-sdk", type=int, default=36)
    args = parser.parse_args()

    apk = Path(args.apk)
    if not apk.is_file():
        fail(f"APK not found: {apk}")

    try:
        with zipfile.ZipFile(apk) as archive:
            names = set(archive.namelist())
            for required in ("AndroidManifest.xml", "resources.arsc"):
                if required not in names:
                    fail(f"missing {required}")
            dex_names = sorted(n for n in names if n.startswith("classes") and n.endswith(".dex"))
            if not dex_names:
                fail("missing classes*.dex")
            manifest = archive.read("AndroidManifest.xml")
            resources = archive.read("resources.arsc")
            dex = b"".join(archive.read(name) for name in dex_names)
    except zipfile.BadZipFile:
        fail("APK is not a valid zip file")

    if b"${applicationId}" in manifest:
        fail("manifest still contains the ${applicationId} placeholder")

    missing = [marker.decode() for marker in DEX_MARKERS if marker not in dex]
    if missing:
        fail("missing Material 3 dex classes: " + ", ".join(missing))

    missing = [marker.decode() for marker in RES_MARKERS if marker not in resources]
    if missing:
        fail("missing Material 3 resources: " + ", ".join(missing))

    badging = run([args.aapt2, "dump", "badging", str(apk)])
    if badging.returncode != 0:
        fail("aapt2 dump badging failed:\n" + badging.stdout)
    package = re.search(r"package: name='([^']+)'", badging.stdout)
    target = re.search(r"targetSdkVersion:'(\d+)'", badging.stdout)
    if not package:
        fail("badging output has no package name")
    if not target:
        fail("badging output has no targetSdkVersion")
    if int(target.group(1)) < args.min_target_sdk:
        fail(f"targetSdkVersion {target.group(1)} is older than required {args.min_target_sdk}")
    if "${applicationId}" in badging.stdout:
        fail("badging output contains an unresolved manifest placeholder")

    xmltree = run([args.aapt2, "dump", "xmltree", str(apk), "AndroidManifest.xml"])
    if xmltree.returncode != 0:
        fail("aapt2 dump xmltree failed:\n" + xmltree.stdout)
    for marker in ("android.intent.action.MAIN", "android.intent.category.LAUNCHER", "android:label", "android:theme"):
        if marker not in xmltree.stdout:
            fail(f"manifest is missing {marker}")

    signature = run([args.apksigner, "verify", "--verbose", str(apk)])
    if signature.returncode != 0 or "Verifies" not in signature.stdout:
        fail("APK signature verification failed:\n" + signature.stdout)

    print(f"PASS: {apk.name}")
    print(f"  package: {package.group(1)}")
    print(f"  targetSdkVersion: {target.group(1)}")
    print(f"  dex files: {len(dex_names)}")
    print(f"  Material 3 dex classes: {len(DEX_MARKERS)}/{len(DEX_MARKERS)}")
    print(f"  Material 3 resources: {len(RES_MARKERS)}/{len(RES_MARKERS)}")
    print("  signature: verified")


if __name__ == "__main__":
    main()
