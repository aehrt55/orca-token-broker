"""Exercise deployment and rotation offline with real leaf certificates."""
import base64
import contextlib
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

os.umask(0o077)
deploy = Path(__file__).resolve().parents[1] / "deploy"
execute = runpy.run_path(deploy / "refresh-lease.py")["execute"]
mod = execute.__globals__
mod["SSL"] = shutil.which("openssl")
real_run = mod["run"]
account = "123456789012"
os.environ["AWS_ACCESS_KEY_ID"] = "never-inherit"
os.environ["AWS_PROFILE"] = "never-inherit"


def expires(minutes):
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z")


def fixture(*args, env=None):
    global sequence
    if args[0] == mod["SSL"]:
        return real_run(*args, env=env)
    if args[0] == "/usr/bin/osascript":
        reminders.append(args[0])
        return b""
    if args[2] == "describe-cluster":
        assert env["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"] == "true"
        return json.dumps(dict(cluster=aws))
    assert env["AWS_SHARED_CREDENTIALS_FILE"] == env["AWS_CONFIG_FILE"] == "/dev/null"
    assert "AWS_PROFILE" not in env and "never-inherit" not in env.values()
    assert args[args.index("--region") + 1] == target["region"]
    if args[0] == mod["HELPER"]:
        assert args[args.index("--role-arn") + 1] == identity["role"]
        assert args[args.index("--trust-anchor-arn") + 1] == identity["anchor"]
        assert args[args.index("--certificate") + 1].read_bytes() == expected.read_bytes()
        assert "AWS_ACCESS_KEY_ID" not in env
        sequence += 1
        return json.dumps(dict(Expiration=expires(sts_minutes), AccessKeyId="fixture",
                               SecretAccessKey="fixture", SessionToken="fixture"))
    assert args[2] == "get-token" and args[args.index("--cluster-name") + 1] == target["cluster"]
    assert env["AWS_ACCESS_KEY_ID"] == "fixture" and "fixture" not in args
    return json.dumps(dict(kind="ExecCredential", status=dict(token=prefix + str(sequence),
                           expirationTimestamp=expires(minutes))))


class Connection:
    def __init__(self, host, context, timeout):
        assert "https://" + host == target["url"] and context.cert_store_stats()["x509_ca"] == 1
        assert context.check_hostname

    def request(self, method, path, body, headers):
        assert headers["Authorization"] == "Bearer " + prefix + str(sequence)
        if path.endswith("/selfsubjectaccessreviews"):
            attrs = json.loads(body)["spec"]["resourceAttributes"]
            assert method == "POST" and attrs["namespace"] == target["namespace"]
            allow = (attrs["resource"] == "leases" and attrs["verb"] in ("get", "update") and
                     attrs.get("name") == "broker-leader")
            residual = (legacy_grant is not None and attrs["resource"] == "leases"
                        and (attrs.get("name"), attrs["verb"]) == legacy_grant)
            self.data = dict(status=dict(allowed=allow or overprivileged or residual))
        elif method == "POST":
            assert path.endswith("/selfsubjectreviews")
            self.data = dict(status=dict(userInfo=dict(username="arn:fixture/" + name + "/session",
                             groups=["system:authenticated", group])))
        else:
            assert path.startswith("/apis/coordination.k8s.io/v1/namespaces/" + target["namespace"] + "/leases/")
            seen.add(path.split("/")[-1])
            self.data = dict(metadata=dict(name=path.split("/")[-1], namespace=target["namespace"]))

    def getresponse(self):
        return self

    status = 200

    def read(self, limit):
        return json.dumps(self.data).encode()

    def close(self):
        pass


def reject(*args):
    try:
        execute(*args)
    except (ValueError, OSError, subprocess.CalledProcessError):
        return
    raise AssertionError("invalid input accepted")


def openssl(*args):
    real_run(mod["SSL"], *args)


def leaf(path, cn, key, days):
    openssl("req", "-new", "-key", key, "-subj", "/CN=" + cn, "-out", home / "csr")
    openssl("x509", "-req", "-in", home / "csr", "-CA", home / "issuer.pem",
            "-CAkey", home / "issuer.key", "-days", str(days), "-extfile", home / "ext", "-out", path)


with tempfile.TemporaryDirectory(dir=sys.argv[1]) as tmp, \
        patch("http.client.HTTPSConnection", Connection), patch.dict(mod, run=fixture):
    home = Path(tmp).resolve()
    broker, shared, token = (home / p for p in ["broker.json", "target.json", "lease-token"])
    live, first, second, wrong, key = (home / p for p in ["machine.pem", "initial", "next", "bad", "machine.key"])
    for filename in ("machine.key", "other.key", "issuer.key"):
        openssl("genrsa", "-out", home / filename, "2048")
    openssl("req", "-new", "-x509", "-key", home / "issuer.key", "-days", "365",
            "-subj", "/CN=issuer", "-addext", "basicConstraints=critical,CA:TRUE", "-out", home / "issuer.pem")
    (home / "ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")
    ca = base64.b64encode((home / "issuer.pem").read_bytes()).decode()
    sequence = 0
    example = json.loads((deploy / "eks.example.json").read_bytes())
    sample = dict(status="ACTIVE", name=example["cluster"], endpoint="https://orchard.invalid",
                  arn="arn:aws:eks:{region}:{account}:cluster/{cluster}".format(**example),
                  accessConfig=dict(authenticationMode="API_AND_CONFIG_MAP"),
                  certificateAuthority=dict(data=ca))
    out = home / "rendered"
    command = [sys.executable, "-IB", deploy / "render-eks.py", deploy / "eks.example.json", out]
    for data in [dict(sample, name="wrong"), dict(sample, accessConfig=dict(authenticationMode="CONFIG_MAP"))]:
        assert subprocess.run(command, input=json.dumps(dict(cluster=data)).encode(),
                              capture_output=True).returncode != 0 and not out.exists()
    subprocess.run(command, input=json.dumps(dict(cluster=sample)).encode(), check=True)
    values = json.loads((out / "election.values.json").read_bytes())
    groups = [json.loads((out / ("node-" + n + ".json")).read_bytes())["group"]
              for n in example["anchors"]]
    assert len(set(groups)) == 2
    assert values == dict(groups=sorted(groups))
    assert not (out / "election.json").exists()
    for bad in [dict(example, aliases=["old"]),dict(example, lease_name="gh-broker-mare")]:
        invalid=home / "legacy.json"
        invalid.write_text(json.dumps(bad))
        assert subprocess.run(command[:3]+[invalid,home/"invalid"], input=json.dumps(dict(cluster=sample)).encode(),capture_output=True).returncode != 0
        assert not (home/"invalid").exists()
    long = dict(example, cluster="My_Cluster" + "x" * 90)
    data = dict(sample, name=long["cluster"], arn="arn:aws:eks:{region}:{account}:cluster/{cluster}".format(**long))
    runpy.run_path(deploy / "render-eks.py")["render"](long, data, home / "long")
    assert len(json.loads((home / "long/node-north.json").read_bytes())["subject"]) <= 64
    print("PASS standalone EKS rendering", example["cluster"], example["region"], example["namespace"])
    for cluster, region, node in (("one", "us-east-1", "mini"), ("two", "us-west-2", "mini"),
                                  ("two", "us-west-2", "air"),
                                  *((example["cluster"], example["region"], n) for n in example["anchors"])):
        broker.write_text(json.dumps(dict(signers=[dict(alias="first"), dict(alias="second")],
                                          lease=dict(target=str(shared), token=str(token), node=node))))
        reminders = []
        (home / ".warned").unlink(missing_ok=True)
        target = dict(cluster=cluster, account=account, region=region, ca=ca, lease_name="broker-leader",
                      url="https://" + cluster + ".invalid", namespace="ns-" + cluster)
        shared.write_text(json.dumps(target))
        name = group = "gh-broker-" + cluster + "-" + node
        aws = dict(status="ACTIVE", name=cluster, arn=f"arn:aws:eks:{region}:{account}:cluster/{cluster}",
                   endpoint=target["url"], certificateAuthority=dict(data=ca))
        arn = f"arn:aws:rolesanywhere:{region}:{account}:"
        uid = "12345678-aaaa-0000-9999-aaaaaaaaaaaa"
        identity = dict(node=node, group=name, subject=name, role=f"arn:aws:iam::{account}:role/{name}",
                        profile=arn + "profile/" + uid, anchor=arn + "trust-anchor/" + uid)
        if cluster == example["cluster"]:
            aws = sample
            shared.write_bytes((out / "target.json").read_bytes())
            target = json.loads(shared.read_bytes())
            identity = json.loads((out / ("node-" + node + ".json")).read_bytes())
            trust = json.loads((out / ("node-" + node + ".trust.json")).read_bytes())["Statement"][0]
            assert trust["Condition"]["ArnEquals"]["aws:SourceArn"] == example["anchors"][node]
            assert trust["Condition"]["StringEquals"]["aws:PrincipalTag/x509Subject/CN"] == name
            identity["profile"] = arn + "profile/" + uid
        original = shared.read_bytes()
        (home / "identity.json").write_text(json.dumps(identity))
        reject("refresh", broker)
        for field, value in (("name", "other"), ("endpoint", "https://other.invalid"),
                             ("arn", aws["arn"] + "x"), ("certificateAuthority", dict(data="other")),
                             ("status", "UPDATING")):
            with patch.dict(aws, {field: value}):
                reject("preflight", broker)
            assert not (home / "checked").exists()
        execute("preflight", broker)
        shared.write_text(json.dumps(dict(target, namespace="other")))
        reject("refresh", broker)
        shared.write_bytes(original)
        (home / "identity.json").write_text(json.dumps(dict(identity, node="wrong")))
        reject("refresh", broker)
        (home / "identity.json").write_text(json.dumps(identity))
        leaf(first, name, key, 1)
        leaf(second, name, key, 90)
        expected, minutes, sts_minutes, prefix = first, 14, 15, "k8s-aws-v1."
        seen = set()
        legacy_grant = None
        overprivileged = False
        with contextlib.redirect_stderr(io.StringIO()) as warnings:
            execute("activate", broker, first)
            reject("check", broker)
            execute("refresh", broker)
            execute("refresh", broker)
        assert len(reminders) == 1 and warnings.getvalue().count("within 30 days") == 4
        assert seen == {"broker-leader"}
        saved = token.read_bytes()
        assert saved == hashlib.sha256(shared.read_bytes() + b"\0" + node.encode()).hexdigest().encode() + b"\n" + (prefix + str(sequence)).encode()
        assert token.stat().st_mode & 0o777 == 0o600
        for cn, k in ((name + "-other", key), (name, home / "other.key")):
            leaf(wrong, cn, k, 90)
            reject("activate", broker, wrong)
        openssl("req", "-new", "-x509", "-key", key, "-subj", "/CN=" + name,
                "-addext", "basicConstraints=critical,CA:FALSE", "-out", wrong)
        reject("activate", broker, wrong)
        wrong.write_bytes(b"invalid")
        reject("activate", broker, wrong)
        expected = second
        group = "wrong"
        reject("activate", broker, second)
        group = name
        overprivileged = True
        reject("activate", broker, second)
        overprivileged = False
        for legacy_grant in [("gh-broker-first", "get"), ("gh-broker-second", "update")]:
            reject("activate", broker, second)
        legacy_grant = None
        for minutes, sts_minutes, prefix in [(2, 15, prefix), (120, 15, prefix), (14, 60, prefix),
                                             (14, 15, "k8s-aws-v1.bad value")]:
            reject("activate", broker, second)
        assert token.read_bytes() == saved and live.read_bytes() == first.read_bytes()
        assert not (home / ".candidate").exists()
        minutes, sts_minutes, prefix = 14, 15, "k8s-aws-v1."
        with token.open("rb") as old, live.open("rb") as previous:
            execute("activate", broker, second)
            assert previous.read() == first.read_bytes() and old.read() == saved
        assert live.read_bytes() == second.read_bytes() and token.read_bytes() != saved
        execute("check", broker)
        saved = token.read_bytes()
        execute("refresh", broker)
        assert token.read_bytes() != saved
        home.chmod(0o755)
        reject("refresh", broker)
        home.chmod(0o700)
        print("PASS", node, cluster, "target, AWS mismatch rejection, manual leaf replacement, warning, legacy grants rejected, isolated STS and EKS rotation")
