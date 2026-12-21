#!/usr/bin/python3 -I
"""Build a separate local package. Never replace the current installation."""
import argparse
import json
import os
from pathlib import Path
import plistlib
import pwd
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
HOME = Path(pwd.getpwuid(os.getuid()).pw_dir)
SETTINGS = HOME / "Library/Application Support/OrcaTokenBroker/settings"
APP = "OrcaCloudBroker.app"


def build(dest, provision):
    settings = json.loads((SETTINGS / "signing.json").read_bytes())
    team, bundle = settings["team"], settings["bundleID"]
    if (set(settings) != {"team", "bundleID"}
            or not re.fullmatch("[A-Z0-9]{10}", team)
            or not re.fullmatch(r"[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+", bundle)):
        raise SystemExit("Invalid local signing settings")
    if dest.exists() or dest.is_symlink() or dest == ROOT or ROOT in dest.parents:
        raise SystemExit("Choose a new output path outside the checkout")
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix="broker-build.") as temp:
        work = Path(temp)
        # Xcode may write user state. Do not build inside the source checkout.
        shutil.copytree(ROOT / "src", work / "src", ignore=shutil.ignore_patterns("xcuserdata"))
        derived = work / "derived"
        args = ["/usr/bin/xcodebuild", "-project", "OrcaCloudBroker.xcodeproj",
                "-scheme", "OrcaCloudBroker", "-configuration", "Debug",
                "-derivedDataPath", derived, "-destination", "platform=macOS,arch=" + os.uname().machine,
                "DEVELOPMENT_TEAM=" + team, "PRODUCT_BUNDLE_IDENTIFIER=" + bundle, "ONLY_ACTIVE_ARCH=YES", "-quiet"]
        if provision:
            args += ["-allowProvisioningUpdates", "-allowProvisioningDeviceRegistration"]
        subprocess.run(args + ["build"], cwd=work / "src", check=True)
        package = work / "package"
        package.mkdir()
        app = package / APP
        shutil.copytree(derived / "Build/Products/Debug" / APP, app, symlinks=True)
        shutil.copytree(ROOT / "bin", package / "bin", symlinks=True,
                        ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copyfile(ROOT / "THIRD-PARTY-LICENSE", package / "THIRD-PARTY-LICENSE")
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", app], check=True)
        ent = plistlib.loads(subprocess.check_output(
            ["/usr/bin/codesign", "-d", "--entitlements", "-", "--xml", app],
            stderr=subprocess.DEVNULL))
        ident = team + "." + bundle
        if ent != {"com.apple.application-identifier": ident,
                   "com.apple.developer.team-identifier": team,
                   "keychain-access-groups": [ident]}:
            raise SystemExit("Unexpected signature entitlements")
        subprocess.run([package / "bin/orca-gh", "selftest"], check=True)
        package.rename(dest)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--provision", action="store_true",
                        help="Allow Xcode automatic provisioning and device registration")
    options = parser.parse_args()
    build(options.destination.resolve(), options.provision)
