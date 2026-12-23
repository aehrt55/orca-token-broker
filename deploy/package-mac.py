"""Build an isolated arm64 broker app. Never attempts auto-selection of a signing identity."""
import argparse
import datetime as dt
import hashlib
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SIGN = "/usr/bin/codesign"


def validate_profile(profile, team, group, identity):
    ent = profile["Entitlements"]
    # codesign identifies a certificate by its SHA-1 fingerprint.
    certificates = {hashlib.sha1(der).hexdigest() for der in profile["DeveloperCertificates"]}
    if (identity.lower() not in certificates
            or profile["ExpirationDate"] <= dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
            or team not in profile["TeamIdentifier"]
            or ent["com.apple.developer.team-identifier"] != team
            or ent["com.apple.application-identifier"] != group
            or not {group, team + ".*"}.intersection(ent["keychain-access-groups"])):
        raise ValueError("profile does not authorize expected team and group")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--adhoc", action="store_true", help="offline fixture only")
    mode.add_argument("--identity", help="approved signing certificate SHA-1")
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--team", required=True)
    parser.add_argument("--bundle", required=True)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    team, bundle, app = args.team, args.bundle, args.output.absolute()
    if (not re.fullmatch("[A-Z0-9]{10}", team)
            or not re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", bundle)
            or app.suffix != ".app" or app.exists() or app.is_symlink()):
        parser.error("expected team ID, bundle ID and new .app path")
    group = team + "." + bundle
    ent = {"com.apple.application-identifier": group,
           "com.apple.developer.team-identifier": team,
           "keychain-access-groups": [group]}
    if args.adhoc:
        if args.profile:
            parser.error("ad hoc mode cannot use a provisioning profile")
    elif not args.profile or not re.fullmatch("[0-9a-fA-F]{40}", args.identity):
        parser.error("explicit certificate SHA-1 and profile required")

    target = ROOT / "target"
    subprocess.run(["cargo", "build", "--locked", "--offline", "--release",
                    "--target", "aarch64-apple-darwin", "--target-dir", target],
                   cwd=ROOT, check=True)
    with tempfile.TemporaryDirectory(dir=app.parent) as scratch:
        path = Path(scratch) / app.name
        contents = path / "Contents"
        mac = contents / "MacOS"
        mac.mkdir(parents=True)
        shutil.copy2(target / "aarch64-apple-darwin/release/gh-broker", mac)
        info = plistlib.loads((ROOT / "src/Info.plist").read_bytes())
        info.update(CFBundleIdentifier=bundle, CFBundleExecutable="gh-broker",
                    CFBundleName="GitHub App Broker")
        (contents / "Info.plist").write_bytes(plistlib.dumps(info))
        entfile = Path(scratch) / "entitlements.plist"
        entfile.write_bytes(plistlib.dumps(ent))
        verify = [SIGN, "--verify", "--strict"]
        if args.identity:
            profile = contents / "embedded.provisionprofile"
            shutil.copyfile(args.profile, profile)
            data = subprocess.check_output(["/usr/bin/security", "cms", "-D", "-i", profile])
            validate_profile(plistlib.loads(data), team, group, args.identity)
            verify += ["-R", f'anchor apple generic and identifier "{bundle}" '
                       f'and certificate leaf[subject.OU] = "{team}"']
        subprocess.run([SIGN, "--force", "--sign", args.identity or "-",
                        "--timestamp" if args.identity else "--timestamp=none",
                        "--options", "runtime", "--entitlements", entfile, path], check=True)
        subprocess.run([*verify, path], check=True)
        actual = subprocess.check_output([SIGN, "-d", "--entitlements", "-", "--xml", path])
        if plistlib.loads(actual) != ent:
            raise ValueError("signed entitlements differ")
        path.rename(app)
    print("PASS bundle signature and exact entitlements",
          "(ad hoc, ineligible for Broker)" if args.adhoc else "(requires deployment checks)")


if __name__ == "__main__":
    main()
