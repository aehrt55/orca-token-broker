"""Offline packaging and credential rotation checks using in-memory fixtures."""
import datetime as dt
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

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

with tempfile.TemporaryDirectory(dir=sys.argv[1]) as tmp:
    path = Path(tmp) / "lease-token"

    def refresh(token, minutes, ok):
        doc = dict(kind="ExecCredential", status=dict(token=token,
                   expirationTimestamp=(now + dt.timedelta(minutes=minutes)).isoformat()))
        result = subprocess.run([sys.executable, "-IB", root / "deploy/refresh-lease.py", path],
                                input=json.dumps(doc).encode(), capture_output=True)
        assert (result.returncode == 0) == ok
        assert token.encode() not in result.stderr + result.stdout

    refresh("k8s-aws-v1.first", 15, True)
    with path.open() as previous:
        refresh("k8s-aws-v1.second", 15, True)
        assert previous.read() == "k8s-aws-v1.first"
    assert path.stat().st_mode & 0o777 == 0o600
    refresh("k8s-aws-v1.stale", 2, False)
    refresh("k8s-aws-v1.long", 120, False)
    refresh("k8s-aws-v1.bad value", 15, False)
    path.parent.chmod(0o755)
    refresh("k8s-aws-v1.public", 15, False)
    assert path.read_text() == "k8s-aws-v1.second"
print("PASS synthetic profile constraints, short-lived atomic rotation, failure retains prior file")
