# Embedded in the broker. Only the private input fd carries the machine credential.
import base64
import os
import resource
import stat
import sys
import uuid

def require(ok):
    if not ok:
        raise ValueError()

def fetch():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    require(stat.S_ISFIFO(os.fstat(0).st_mode) and stat.S_ISFIFO(os.fstat(1).st_mode))
    reply = os.dup(1)
    os.dup2(2, 1)  # stdout/stderr from the SDK go to /dev/null
    sys.path.append("/Library/Application Support/gh-broker/bitwarden-2.1.0")
    import bitwarden_sdk as bw
    require(bw.__version__ == "2.1.0")
    region, alias, org, project, secret = sys.argv[1:6]
    require(region in ("com", "eu"))
    token = sys.stdin.buffer.read(4097)
    require(0 < len(token) <= 4096 and all(33 <= c <= 126 for c in token))
    client = bw.BitwardenClient(bw.ClientSettings(
        api_url="https://api.bitwarden." + region,
        identity_url="https://identity.bitwarden." + region,
        device_type=bw.DeviceType.SDK, user_agent="gh-broker/1"))
    auth = client.auth().login_access_token(token.decode("ascii"))
    require(auth.success is True and auth.data.authenticated is True)
    response = client.secrets().get(secret)
    require(response.success is True)
    item = response.data
    require((item.organization_id, item.project_id, item.id, item.key) ==
            (uuid.UUID(org), uuid.UUID(project), uuid.UUID(secret), alias))
    require(len(item.value) <= 8192)
    head, *body, tail = item.value.encode("ascii").splitlines()
    require(head in (b"-----BEGIN RSA PRIVATE KEY-----", b"-----BEGIN PRIVATE KEY-----"))
    require(tail == head.replace(b"BEGIN", b"END"))
    der = base64.b64decode(b"".join(body), validate=True)
    require(0 < len(der) <= 4096 and os.write(reply, der) == len(der))
    os.close(reply)

try:
    fetch()
except BaseException:
    sys.exit(1)
