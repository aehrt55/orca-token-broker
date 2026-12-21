#!/usr/bin/python3 -I
"""Check policy and configuration offline. No provisioning, network or keychain."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parent.parent


def suite(exe):
    def validate(config, expected=0):
        test = subprocess.run([exe, "validate-settings"], input=json.dumps(config).encode(),
                              capture_output=True)
        if test.returncode != expected:
            raise SystemExit("Unexpected settings validation result")

    subprocess.run([exe, "selftest"], check=True)
    example = json.loads((root / "examples/broker.example.json").read_bytes())
    app = example["apps"][0]
    validate(example)
    validate(dict(example, owner="another-team", apps=[dict(app, enabled=True)]))
    validate(dict(example, apps=[dict(app, enabled=True)], relay={
        "bot": "DemoBot", "label": "org.example.relay",
        "remoteID": "00000000-0000-4000-8000-000000000002", "remoteName": "peer",
        "coordinatorName": "home", "grantDirectory": "relay/grants"
    }))
    bad = [dict(example, owner="../other"), dict(example, ownerID=0),
           dict(example, unknown=True), dict(example, apps=[]),
           dict(example, apps=[app, app]), dict(example, scratchRoot="/a/b c"),
           dict(example, apps=[dict(app, bot="invalid")]),
           dict(example, apps=[dict(app, install=-1)]),
           dict(example, apps=[dict(app, enabled="true")]),
           dict(example, apps=[dict(app, slug="a/b")]),
           dict(example, apps=[dict(app, privateKey="forbidden")])]
    for config in bad:
        validate(config, 77)
    print(len(bad) + 3, "settings tests passed")
    subprocess.run([sys.executable, "-I", "-B", root / "tests/test_dispatch.py"], check=True)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: tests/check.py EXISTING_SCRATCH_DIRECTORY")
    src = root / "src"
    with tempfile.TemporaryDirectory(dir=Path(sys.argv[1]).resolve()) as folder:
        obj = Path(folder) / "lineage.o"
        binary = Path(folder) / "broker"
        subprocess.run(["xcrun", "clang", "-c", src / "lineage.c", "-o", obj], check=True)
        subprocess.run(["xcrun", "swiftc", "-swift-version", "5", "-import-objc-header",
                        src / "origin.h", *sorted(src.glob("*.swift")), obj, "-o", binary],
                       check=True)
        suite(binary)
