"""Offline packaging checks using in-memory fixtures."""
import datetime as dt
import hashlib
from pathlib import Path
import runpy

root = Path(__file__).resolve().parents[1]
validate = runpy.run_path(root / "deploy/package-mac.py")["validate_profile"]
team = "ABCDEFGHIJ"
group = team + ".org.example.test"
now = dt.datetime.now(dt.timezone.utc)
identity = hashlib.sha1(b"fixture").hexdigest()
profile = {
    "DeveloperCertificates": [b"fixture"],
    "TeamIdentifier": [team],
    "ExpirationDate": (now + dt.timedelta(days=1)).replace(tzinfo=None),
    "Entitlements": {"com.apple.developer.team-identifier": team,
                     "com.apple.application-identifier": group,
                     "keychain-access-groups": [team + ".*"]},
}
validate(profile, team, group, identity)
for bad in [dict(profile, DeveloperCertificates=[b"other"]),
            dict(profile, TeamIdentifier=[]),
            dict(profile, ExpirationDate=now.replace(tzinfo=None)),
            dict(profile, Entitlements={**profile["Entitlements"], "keychain-access-groups": []})]:
    try:
        validate(bad, team, group, identity)
    except ValueError:
        continue
    raise AssertionError("invalid profile accepted")

print("PASS synthetic profile constraints")
