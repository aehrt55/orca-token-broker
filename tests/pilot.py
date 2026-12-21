#!/usr/bin/python3 -I
"""Explicit integration test using only a new synthetic iCloud Keychain item."""
import re
import subprocess
import sys
import uuid
from pathlib import Path

if len(sys.argv) != 2:
    raise SystemExit("Usage: tests/pilot.py PACKAGE_DIRECTORY")
tools = Path(sys.argv[1]).resolve() / "bin"


def run(*args, denied=False, alias="orca-gh"):
    result = subprocess.run([tools / alias, *args], capture_output=True, text=True, timeout=45)
    if result.returncode != (77 if denied else 0):
        raise SystemExit("Unexpected result during " + " ".join(args[:2]) + " " + result.stderr.strip()[:126])
    return result.stdout


run("check-settings")
receipt = run("pilot", "new")
tag, identifier, fingerprint = receipt.splitlines()[0].split()
if (tag != "pilot" or str(uuid.UUID(identifier)).upper() != identifier
        or not re.fullmatch("[a-f0-9]{64}", fingerprint)):
    raise SystemExit("Unexpected pilot receipt")
try:
    if "signed verified duplicate-denied" not in receipt:
        raise SystemExit("Incomplete pilot")
    run("pilot", "verify", identifier, fingerprint, alias="relay-signer")
    run("pilot", "verify", identifier, "0" * 64, denied=True)
    run("pilot", "clear", identifier, "0" * 64, denied=True)
    run("pilot", "verify", identifier, fingerprint)
finally:
    run("pilot", "clear", identifier, fingerprint)
run("pilot", "absent", identifier, fingerprint)
run("pilot", "verify", identifier, fingerprint, denied=True)
print("Synthetic signature, readback, mismatch refusals and cleanup passed")
