"""Mac one-shot Lease credential refresh. Only preflight uses operator AWS access."""
import argparse
import base64
import datetime as dt
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import tempfile

AWS = "/opt/homebrew/bin/aws"
SSL = "/opt/homebrew/bin/openssl"
HELPER = "/opt/gh-broker/bin/aws_signing_helper"


def require(condition):
    if not condition:
        raise ValueError("Lease validation failed")


def private(path):
    require(path.is_absolute())
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        s = os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid in (0, os.geteuid())
                and not s.st_mode & 0o077)
        data = f.read(65537)
        require(0 < len(data) <= 65536)
        return data


def directory(path):
    s = path.lstat()
    require(path.is_absolute() and stat.S_ISDIR(s.st_mode)
            and s.st_uid == os.geteuid() and not s.st_mode & 0o077)


def atomic(path, data):
    directory(path.parent)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def run(*args, env=None):
    return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                          env=env, check=True, timeout=30).stdout


def target_config(lease):
    raw = private(Path(lease["target"]))
    t = json.loads(raw)
    node = lease["node"]
    require(set(lease) == {"target", "node", "token"})
    context = validate_target(t, node)
    binding = hashlib.sha256(raw + b"\0" + node.encode()).hexdigest().encode()
    return t, context, binding


def validate_target(t, node):
    require(re.fullmatch(r"[a-z](?:[a-z0-9-]{0,29}[a-z0-9])?", node))
    require(set(t) == {"cluster", "region", "account", "namespace", "lease_name", "url", "ca"}
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}", t["cluster"])
            and re.fullmatch(r"[a-z0-9-]+", t["region"])
            and re.fullmatch(r"[0-9]{12}", t["account"])
            and re.fullmatch(r"https://[A-Za-z0-9.-]+", t["url"])
            and re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", t["namespace"])
            and t["lease_name"] == "broker-leader")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=base64.b64decode(t["ca"], validate=True).decode("ascii"))
    return context


def preflight(t):
    cluster = json.loads(run(AWS, "eks", "describe-cluster", "--region", t["region"],
                             "--name", t["cluster"], "--output", "json", "--no-cli-pager",
                             env=dict(os.environ, AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true")))["cluster"]
    validate_cluster(t, cluster)


def validate_cluster(t, cluster):
    require(cluster["status"] == "ACTIVE" and cluster["name"] == t["cluster"]
            and cluster["arn"] == "arn:aws:eks:{region}:{account}:cluster/{cluster}".format(**t)
            and cluster["endpoint"] == t["url"]
            and cluster["certificateAuthority"]["data"] == t["ca"])


def machine_name(t, node):
    # IAM roles are limited to 64 characters. RoleBinding names must be DNS-safe.
    cluster = t["cluster"]
    if not re.fullmatch(r"[a-z0-9-]+", cluster) or len(cluster) + len(node) > 53:
        cluster = hashlib.sha256(cluster.encode()).hexdigest()[:20]
    return "gh-broker-" + cluster + "-" + node


def identity(t, node, home):
    i = json.loads(private(home / "identity.json"))
    name = machine_name(t, node)
    require(i["node"] == node and i["subject"] == i["group"] == name
            and i["role"] == "arn:aws:iam::" + t["account"] + ":role/" + name)
    for field, kind in (("anchor", "trust-anchor"), ("profile", "profile")):
        validate_arn(t, kind, i[field])
    return i


def validate_arn(t, kind, arn):
    prefix = "arn:aws:rolesanywhere:{region}:{account}:".format(**t)
    require(re.fullmatch(re.escape(prefix + kind + "/") +
                         r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", arn))


def validate_leaf(cert, home, name, env):
    key = home / "machine.key"
    issuer = home / "issuer.pem"
    private(key)
    # Trust only the independently enrolled direct issuer. A dedicated intermediate
    # need not ship its organization's root or confer trust on its sibling CAs.
    authority = private(issuer)
    require(authority.count(b"-----BEGIN ") == 1 and authority.startswith(b"-----BEGIN CERTIFICATE-----"))
    require(b"CA:TRUE" in run(SSL, "x509", "-in", issuer, "-noout", "-ext", "basicConstraints", env=env))
    pem = private(cert)
    require(pem.count(b"-----BEGIN ") == 1 and pem.startswith(b"-----BEGIN CERTIFICATE-----"))
    run(SSL, "verify", "-partial_chain", "-trusted", issuer, "-purpose",
        "sslclient", cert, env=env)
    x509 = (SSL, "x509", "-in", cert, "-noout")
    require(run(*x509, "-subject", "-nameopt", "RFC2253", env=env).strip()
            == b"subject=CN=" + name.encode())
    require(b"CA:FALSE" in run(*x509, "-ext", "basicConstraints", env=env))
    require(run(*x509, "-pubkey", env=env) ==
            run(SSL, "pkey", "-in", key, "-passin", "pass:", "-pubout", env=env))
    try:
        run(*x509, "-checkend", str(30 * 86400), env=env)
    except subprocess.CalledProcessError as e:
        require(e.returncode == 1)
        print("WARNING Lease machine certificate expires within 30 days", file=sys.stderr)
        return False
    return True


def remind(home, env):
    # Best effort in an interactive LaunchAgent. stderr remains the alert source.
    stamp = home / ".warned"
    today = dt.date.today().isoformat().encode()
    try:
        if not stamp.exists() or private(stamp) != today:
            run("/usr/bin/osascript", "-e",
                'display notification "Lease machine certificate expires within 30 days. Renew now." with title "GH Broker"',
                env=env)
            atomic(stamp, today)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass


def remaining(value):
    return (dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
            - dt.datetime.now(dt.timezone.utc)).total_seconds()


def credential(t, i, cert, env):
    session = json.loads(run(HELPER, "credential-process", "--region", t["region"],
                             "--certificate", cert, "--private-key", cert.parent / "machine.key",
                             "--trust-anchor-arn", i["anchor"], "--profile-arn", i["profile"],
                             "--role-arn", i["role"], "--session-duration", "900", env=env))
    require(300 < remaining(session["Expiration"]) <= 960)
    aws = dict(env, AWS_ACCESS_KEY_ID=session["AccessKeyId"],
               AWS_SECRET_ACCESS_KEY=session["SecretAccessKey"], AWS_SESSION_TOKEN=session["SessionToken"])
    doc = json.loads(run(AWS, "eks", "get-token", "--region", t["region"], "--cluster-name",
                         t["cluster"], "--output", "json", "--no-cli-pager", env=aws))
    token = doc["status"]["token"]
    require(doc["kind"] == "ExecCredential" and 300 < remaining(doc["status"]["expirationTimestamp"]) <= 3600
            and 11 < len(token) <= 65536 and re.fullmatch(r"k8s-aws-v1\.[A-Za-z0-9_=-]+", token))
    return token


def verify_access(t, i, token, context, audit, legacy_names):
    def request(path, body=None):
        conn = http.client.HTTPSConnection(t["url"][8:], context=context, timeout=8)
        try:
            conn.request("POST" if body else "GET", path, json.dumps(body) if body else None,
                         {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
            r = conn.getresponse()
            require(r.status in (200, 201))
            return json.loads(r.read(1 << 20))
        finally:
            conn.close()

    user = request("/apis/authentication.k8s.io/v1/selfsubjectreviews",
                   dict(apiVersion="authentication.k8s.io/v1", kind="SelfSubjectReview",
                        spec={}))["status"]["userInfo"]
    require("/" + i["subject"] + "/" in user["username"]
            and set(user["groups"]) - {"system:authenticated"} == {i["group"]})
    def authorize(verb, resource, name=None, allowed=False):
        attrs = dict(namespace=t["namespace"], resource=resource, verb=verb,
                     group="coordination.k8s.io" if resource == "leases" else "")
        if name:
            attrs["name"] = name
        status = request("/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
                         dict(apiVersion="authorization.k8s.io/v1", kind="SelfSubjectAccessReview",
                              spec=dict(resourceAttributes=attrs)))["status"]
        require(not status.get("evaluationError") and status["allowed"] is allowed)

    if audit:
        for resource in ("leases", "secrets", "pods"):
            authorize("list", resource)
            authorize("get", resource, "outside-broker")
        authorize("update", "leases", "outside-broker")
        authorize("create", "leases")
        authorize("watch", "leases")
        # A name-scoped grant from 0.1.0 is invisible to the generic negative check.
        for legacy in legacy_names:
            for verb in ("get", "update"):
                authorize(verb, "leases", legacy)
    name = t["lease_name"]
    if audit:
        for verb in ("get", "update"):
            authorize(verb, "leases", name, True)
        for verb in ("patch", "delete"):
            authorize(verb, "leases", name)
    obj = request("/apis/coordination.k8s.io/v1/namespaces/" + t["namespace"] + "/leases/" + name)
    require(obj["metadata"]["name"] == name and obj["metadata"]["namespace"] == t["namespace"])


def execute(action, broker, candidate=None):
    settings = json.loads(private(broker))
    lease = settings["lease"]
    legacy_names = []
    if action == "activate":
        aliases = [s["alias"] for s in settings["signers"]]
        require(aliases and len(set(aliases)) == len(aliases)
                and all(re.fullmatch(r"[a-z0-9-]{1,100}", a) for a in aliases))
        legacy_names = ["gh-broker-" + alias for alias in aliases]
    token = Path(lease["token"])
    home = token.parent
    directory(home)
    require(token.name == "lease-token")
    with os.fdopen(os.open(home / ".lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        receipt = home / "checked"
        if action == "preflight":
            receipt.unlink(missing_ok=True)
        t, context, binding = target_config(lease)
        if action == "preflight":
            preflight(t)
            atomic(receipt, binding)
            return
        i = identity(t, lease["node"], home)
        env = dict(PATH="/usr/bin:/bin", HOME=str(home), AWS_EC2_METADATA_DISABLED="true",
                   AWS_CONFIG_FILE="/dev/null", AWS_SHARED_CREDENTIALS_FILE="/dev/null")
        current = home / "machine.pem"
        if action == "check":
            require(validate_leaf(current, home, i["subject"], env))
            return
        require(private(receipt) == binding)
        cert = current
        try:
            if action == "activate":
                cert = home / ".candidate"
                atomic(cert, private(candidate))
            if not validate_leaf(cert, home, i["subject"], env) and action == "refresh":
                remind(home, env)
            value = credential(t, i, cert, env)
            verify_access(t, i, value, context, action == "activate", legacy_names)
            if action == "activate":
                os.replace(cert, current)
            atomic(token, binding + b"\n" + value.encode("ascii"))
        finally:
            if action == "activate":
                cert.unlink(missing_ok=True)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("preflight", "activate", "refresh", "check"))
    parser.add_argument("broker", type=Path)
    parser.add_argument("candidate", type=Path, nargs="?")
    parser.add_argument("--aws", default=AWS)
    parser.add_argument("--openssl", default=SSL)
    parser.add_argument("--helper", default=HELPER)
    args = parser.parse_args()
    AWS, SSL, HELPER = args.aws, args.openssl, args.helper
    try:
        require(all(Path(p).is_absolute() for p in (AWS, SSL, HELPER)))
        require((args.action == "activate") == bool(args.candidate))
        execute(args.action, args.broker, args.candidate)
    except Exception:
        sys.exit("Lease " + args.action + " failed")
