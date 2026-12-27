"""Run two lab-only servers against local Git, synthetic Apps and a CAS Lease API."""

import base64
import concurrent.futures
import datetime
import hashlib
import http.server
import json
import os
import re
import runpy
import secrets
import shutil
import socket
import ssl
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path

BIN = Path(sys.argv[1]).resolve()
GIT = os.getenv("LAB_GIT", "/usr/bin/git")
OPENSSL = shutil.which("openssl")
GH = os.getenv("LAB_GH", "/opt/homebrew/bin/gh" if sys.platform == "darwin" else "/usr/bin/gh")
APPS = [
    dict(id=i, install=i + 10, slug=f"demo-{name}", alias=name, client=f"client{i}")
    for i, name in enumerate(("michiru", "mare"), 1)
]
REPO = "demo/project"
ACCOUNT = {"login": "Demo", "id": 99}
SECOND = "demo/second"


def call(*args, data=b"", **kw):
    res = sp.run(args, input=data, capture_output=True, timeout=30, **kw)
    if res.returncode:
        raise AssertionError(
            (args[0], res.returncode, res.stderr.decode(errors="replace"))
        )
    return res.stdout


def wait(condition):
    end = time.monotonic() + 15
    while not condition():
        if time.monotonic() > end:
            raise AssertionError("timed out waiting for lab condition")
        time.sleep(0.1)


def unpad(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class Lab(http.server.BaseHTTPRequestHandler):
    lock = threading.Lock()
    leases = {}
    tokens = {}
    revoked = set()
    proofs = set()
    grants = []
    lookups = []
    mints = []
    lookup_fault = None
    excess_scope = False
    lease_down = False
    bad_scope = False
    lose_delete = False
    lose_proof = False
    delete_attempts = 0
    transient_delete = False
    slow_health = False
    started = threading.Event()
    done = threading.Event()
    rotated = threading.Event()

    def log_message(self, *_):
        pass

    def reply(self, code, obj=None, mime="application/json"):
        data = (
            obj if isinstance(obj, bytes) else json.dumps(obj).encode() if obj else b""
        )
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def lease(self, payload):
        if self.lease_down:
            return self.reply(503)
        if self.headers["Authorization"] == "Bearer rotated":
            self.rotated.set()
        else:
            assert self.headers["Authorization"] == "Bearer lab-only"
        with self.lock:
            row = self.leases.setdefault(
                self.path, dict(metadata={"resourceVersion": "1"}, spec={})
            )
            if self.command == "PUT":
                next_row = json.loads(payload)
                assert re.fullmatch(
                    r".*T\d\d:\d\d:\d\d\.\d{6}Z", next_row["spec"]["renewTime"]
                )
                if row["metadata"] != next_row["metadata"]:
                    return self.reply(409)
                row["metadata"]["resourceVersion"] = str(
                    int(row["metadata"]["resourceVersion"]) + 1
                )
                row["spec"] = next_row["spec"]
            return self.reply(200, row)

    def handle_api(self):
        path = self.path
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if path.startswith("/apis/coordination.k8s.io/"):
            return self.lease(raw)
        auth = self.headers["Authorization"]
        if path.startswith(("/app", "/repos/")):
            assert auth.startswith("Bearer ")
            h, c, sig = auth[7:].split(".")
            claims = json.loads(unpad(c))
            app = next(a for a in APPS if a["client"] == claims["iss"])
            assert json.loads(unpad(h))["alg"] == "RS256"
            assert claims["iat"] < time.time() < claims["exp"] <= time.time() + 241
            with tempfile.NamedTemporaryFile(dir=ROOT) as f:
                f.write(unpad(sig))
                f.flush()
                call(
                    OPENSSL,
                    "dgst",
                    "-sha256",
                    "-verify",
                    ROOT / f"{app['id']}.pub",
                    "-signature",
                    f.name,
                    data=f"{h}.{c}".encode(),
                )
            if path == "/app" and self.slow_health and app["alias"] == "mare":
                self.started.set()
                time.sleep(2.4)
                self.done.set()
            if path == "/app":
                return self.reply(200, dict(app, owner=ACCOUNT))
            install = f"/app/installations/{app['install']}"
            row = dict(id=app["install"], account=ACCOUNT, app_id=app["id"], suspended_at=None)
            if path == install:
                return self.reply(200, row)
            if path.startswith("/repos/"):
                assert self.command == "GET" and path.endswith("/installation")
                repo = path.removeprefix("/repos/").removesuffix("/installation")
                self.lookups.append((app["alias"], repo))
                selection = "all" if app["alias"] == "michiru" else "selected"
                if repo != REPO and not (selection == "all" and repo == SECOND):
                    return self.reply(404)
                row.update(repository_selection=selection, target_id=ACCOUNT["id"])
                if isinstance(self.lookup_fault, int):
                    return self.reply(self.lookup_fault)
                if self.lookup_fault:
                    row.update(self.lookup_fault)
                return self.reply(200, row)
            self.mints.append((app["alias"], path, json.loads(raw)))
            assert path == install + "/access_tokens" and self.command == "POST"
            grant = json.loads(raw)
            assert grant["repositories"] in (["project"], ["second"])
            repo = "demo/" + grant["repositories"][0]
            token = "ghs_" + app["alias"] + "_" + secrets.token_hex(20)
            self.tokens[token] = repo
            self.grants.append((app["alias"], grant["permissions"]))
            if self.bad_scope:
                grant["permissions"] = {"administration": "write"}
            exp = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(
                minutes=30
            )
            return self.reply(
                201,
                dict(
                    token=token,
                    permissions=grant["permissions"],
                    repositories=[dict(owner=ACCOUNT, full_name=repo)],
                    expires_at=exp.isoformat(),
                ),
            )
        if path.startswith("/installation/"):
            t = auth.removeprefix("Bearer ")
            assert t in self.tokens
            if path == "/installation/token":
                assert self.command == "DELETE"
                Lab.delete_attempts += 1
                if self.transient_delete:
                    Lab.transient_delete = False
                    return self.reply(503)
                if self.lose_delete:
                    return self.reply(503)
                self.revoked.add(t)
                return self.reply(204)
            assert path == "/installation/repositories"
            if t in self.revoked:
                if self.lose_proof:
                    return self.reply(503)
                self.proofs.add(t)
                return self.reply(401)
            rows = [dict(owner=ACCOUNT, full_name=self.tokens[t])]
            if self.excess_scope:
                rows.append(dict(owner=ACCOUNT, full_name="demo/unrequested"))
            return self.reply(200, dict(total_count=len(rows), repositories=rows))
        assert path.startswith("/demo/project.git/")
        t = (
            base64.b64decode(auth.removeprefix("Basic "))
            .decode()
            .removeprefix("x-access-token:")
        )
        assert t in self.tokens and t not in self.revoked
        p, _, query = path.partition("?")
        result = call(
            GIT,
            "http-backend",
            data=raw,
            env=dict(
                ENV,
                GIT_PROJECT_ROOT=str(ROOT),
                GIT_HTTP_EXPORT_ALL="1",
                PATH_INFO=p,
                QUERY_STRING=query,
                REQUEST_METHOD=self.command,
                HTTP_GIT_PROTOCOL=self.headers.get("Git-Protocol", ""),
                CONTENT_TYPE=self.headers.get("Content-Type", ""),
                CONTENT_LENGTH=str(len(raw)),
            ),
        )
        headers, body = result.split(b"\r\n\r\n", 1)
        parsed = dict(line.decode().split(": ", 1) for line in headers.split(b"\r\n"))
        return self.reply(
            int(parsed.get("Status", "200").split()[0]), body, parsed["Content-Type"]
        )

    do_DELETE = do_GET = do_POST = do_PUT = handle_api


def write(path, obj):
    path.write_text(json.dumps(obj))
    return str(path)


def script(path, code):
    path.write_text(f"#!{sys.executable}\n" + code)
    path.chmod(0o700)
    return str(path)


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def client(*args, app="michiru", conf="pod", code=0, data=b"", cwd=None, managed=False):
    env = dict(
        ENV,
        GH_BROKER_CONFIG=str(ROOT / conf),
        GH_BROKER_APP=app,
        GH_BROKER_MODE="client" if managed else "broker",
    )
    cmd = [ROOT / args[0], *args[1:]] if managed else [BIN, "client", *args]
    res = sp.run(
        cmd, input=data, capture_output=True, cwd=cwd or ROOT, timeout=30, env=env
    )
    for stream in [res.stdout, res.stderr]:
        assert b"ghs_" not in stream and b"PRIVATE KEY" not in stream
        assert all(t.encode() not in stream for t in Lab.tokens)
    if res.returncode != code:
        raise AssertionError(
            (cmd, code, res.returncode, res.stderr[:600], res.stdout[:200])
        )
    return res


def bound_token(path, node, token, extra=b""):
    digest = hashlib.sha256((ROOT / "target").read_bytes() + extra + b"\0" + node.encode()).hexdigest()
    path.write_text(digest + chr(10) + token)
    path.chmod(0o600)


def configure(server):
    global CTX, MAPPING, PORTS
    for a in APPS:
        key = ROOT / f"{a['id']}.der"
        call(OPENSSL, "genrsa", "-traditional", "-out", ROOT / "rsa", "2048")
        call(
            OPENSSL,
            "rsa",
            "-in",
            ROOT / "rsa",
            "-traditional",
            "-outform",
            "DER",
            "-out",
            key,
        )
        call(
            OPENSSL,
            "rsa",
            "-in",
            ROOT / "rsa",
            "-pubout",
            "-out",
            ROOT / f"{a['id']}.pub",
        )
    call(
        OPENSSL,
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=lab-root",
        "-keyout",
        ROOT / "ca.key",
        "-out",
        ROOT / "ca",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-addext",
        "subjectKeyIdentifier=hash",
    )
    call(
        OPENSSL,
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=lab",
        "-keyout",
        ROOT / "tls.key",
        "-out",
        ROOT / "csr",
    )
    (ROOT / "ext").write_text(
        "subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\nauthorityKeyIdentifier=keyid:always\nsubjectKeyIdentifier=hash\nextendedKeyUsage=serverAuth\n"
    )
    call(
        OPENSSL,
        "x509",
        "-req",
        "-in",
        ROOT / "csr",
        "-CA",
        ROOT / "ca",
        "-CAkey",
        ROOT / "ca.key",
        "-set_serial",
        "101",
        "-out",
        ROOT / "tls",
        "-days",
        "1",
        "-extfile",
        ROOT / "ext",
    )
    CTX = ssl.create_default_context(cafile=str(ROOT / "ca"))
    apps = write(ROOT / "apps", APPS)
    MAPPING = hashlib.sha256(Path(apps).read_bytes()).hexdigest()
    (ROOT / "tls.key").chmod(0o600)
    addr = f"127.0.0.1:{server.server_port}"
    PORTS = [port(), port()]
    for tool in ("gh", "git"):
        (ROOT / tool).symlink_to(BIN)
    who = script(
        ROOT / "tailscale",
        """import sys, json, pathlib, os
assert os.environ.get("TAILSCALE_BE_CLI") == "1"
assert sys.argv[1:3] == ["whois", "--json"] and sys.argv[3].startswith("127.0.0.1:")
fault = pathlib.Path(__file__).with_name("whois-fault")
if fault.exists():
    mode = fault.read_text()
    if mode == "gui":
        print("GUI mode")
        sys.exit(0)
    if mode == "error":
        print(json.dumps({"Node":{"Tags":["tag:eks"]}}))
        sys.exit(1)
    if mode == "wrong-tag":
        print(json.dumps({"Node":{"Tags":["tag:other"]}}))
        sys.exit(0)
print(json.dumps({"Node":{"Tags":[] if pathlib.Path(__file__).with_name("revoked").exists() else ["tag:eks"]}}))
""",
    )
    client_config = dict(mapping=MAPPING, git=GIT, gh=GH, scratch=str(ROOT))
    write(
        ROOT / "pod",
        dict(
            client_config,
            ca=str(ROOT / "ca"),
            brokers=[f"127.0.0.1:{p}" for p in PORTS],
        ),
    )
    write(ROOT / "target", dict(url="http://" + addr, namespace="lab", ca="",
                                cluster="isolated", region="local", account="123456789012",
                                lease_name="broker-leader"))
    (ROOT / "target").chmod(0o600)
    for name, p in zip(("mini", "air"), PORTS):
        bound_token(ROOT / (name + ".token"), name, "lab-only")
        gh = script(
            ROOT / f"gh-{name}",
            r"""import json,os,pathlib,sys
assert os.getcwd()=="/" and "GH_BROKER_APP" not in os.environ and "GITHUB_TOKEN" not in os.environ
assert not any("synthetic-" in a for a in [*sys.argv,*os.environ.values()])
assert "TAILSCALE_BE_CLI" not in os.environ
t=os.environ["GH_TOKEN"]
assert os.environ["GH_REPO"]==("demo/second" if "repos/demo/second" in sys.argv else "demo/project")
if "leak" in sys.argv: print(t)
if "one" in sys.argv:
    with pathlib.Path(__file__).with_name("once").open("a") as f: f.write("write\n")
if "interrupt" in sys.argv:
    with pathlib.Path(__file__).with_name("writes").open("a") as f: f.write("write\n")
print(json.dumps([pathlib.Path(__file__).name, t.split("_")[1], sys.argv[1:]]),flush=True)
sys.stdout.buffer.write(sys.stdin.buffer.read())
sys.stderr.buffer.write(b"diagnostic\x00\xff\n")
sys.exit(42 if "exit42" in sys.argv else 0)
""",
        )
        keys = ROOT / (name + "-keys")
        keys.mkdir()
        for app in APPS:
            shutil.copy(ROOT / f"{app['id']}.der", keys)
        path = str(ROOT / (name + ".sock"))
        write(ROOT / name, dict(client_config, socket=path))
        write(
            ROOT / (name + ".json"),
            dict(
                owner="demo",
                owner_id=99,
                signers=[dict(alias=a["alias"], provider="fixture") for a in APPS],
                mapping=MAPPING,
                apps=apps,
                repos=[REPO],
                commands={
                    k: True
                    for k in [
                        "git.read",
                        "git.push",
                        "gh.pr.view",
                        "gh.pr.create",
                        "gh.api",
                        "gh.pr.list",
                    ]
                },
                gh=gh,
                socket=path,
                listen=f"127.0.0.1:{p}",
                cert=str(ROOT / "tls"),
                tls_key=str(ROOT / "tls.key"),
                tailscale=who,
                tag="tag:eks",
                lab_http=addr,
                lab_keys=str(keys),
                lease=dict(
                    target=str(ROOT / "target"),
                    node=name,
                    token=str(ROOT / (name + ".token")),
                ),
            ),
        )


def frame(name):
    data = ("synthetic-" + name).encode("ascii")
    return struct.pack(">H",len(data)) + data


def broker(name, *, source=None):
    env = dict(
        ENV,
        GH_BROKER_CONFIG=str(ROOT / (name + ".json")),
        GH_BROKER_MODE="broker" if name == "air" else "client",
    )
    old = ROOT / (name + ".sock")
    old_stamp = old.stat().st_ctime_ns if old.exists() else None
    with (ROOT / "log").open("ab") as f:
        p = sp.Popen(
            [BIN] if name == "air" else [BIN, "broker"], env=env, stdin=sp.PIPE, stdout=f, stderr=f
        )
        PROCS.append(p)
        p.stdin.write(frame(source or name))
        p.stdin.close()
    wait(
        lambda: (
            (old.is_socket() and old.stat().st_ctime_ns != old_stamp)
            or p.poll() is not None
        )
    )
    assert p.poll() is None
    assert (ROOT / (name + ".sock")).stat().st_mode & 0o777 == 0o600
    return p


def wire(port, op=None, app="michiru", mapping=None, drop=False):
    h = json.dumps(
        dict(app=app, mapping=mapping or MAPPING, operation=op or {"tool": "group-probe"})
    ).encode()
    with socket.create_connection(("127.0.0.1", port), timeout=5) as tcp:
        with CTX.wrap_socket(tcp, server_hostname="127.0.0.1") as s:
            s.sendall(struct.pack(">III", len(h), 0, 0) + h)
            if drop:
                return
            with s.makefile("rb") as r:
                n, out, err = struct.unpack(">III", r.read(12))
                reply = json.loads(r.read(n))
                assert b"ghs_" not in r.read(out + err)
                return reply


def test_git():
    remote = ROOT / "demo/project.git"
    call(GIT, "init", "--bare", "-q", "--initial-branch=main", remote, env=ENV)
    call(GIT, "--git-dir", remote, "config", "http.receivepack", "true", env=ENV)
    seed = ROOT / "seed"
    call(GIT, "clone", "-q", remote, seed, env=ENV)
    call(GIT, "-C", seed, "commit", "-qm", "seed", "--allow-empty", env=ENV)
    call(GIT, "-C", seed, "push", "-q", "origin", "main", env=ENV)
    repo = ROOT / "work"
    url = "https://github.com/demo/project.git"

    def git(*args, **kwargs):
        # Even an accidental fallback to Git's own external HTTPS must fail locally.
        return client(
            "git",
            "-c",
            "http.https://github.com/.proxy=http://127.0.0.1:1",
            *args,
            managed=True,
            **kwargs,
        ).stdout

    assert b"refs/heads/main" in git("ls-remote", "--symref", url, "HEAD")
    git("clone", "--depth=1", "--no-single-branch", url, repo)
    assert git("-C", repo, "remote", "get-url", "origin").strip() == url.encode()
    git("-C", repo, "remote", "set-url", "origin", "git@github.com:demo/project.git")
    git("-C", repo, "switch", "-c", "unrestricted")
    (repo / "blob").write_bytes(os.urandom(120000))
    git("-C", repo, "add", "blob")
    git("-C", repo, "commit", "-qm", "native")
    sha = git("-C", repo, "rev-parse", "HEAD").strip()
    assert b"new branch" in git(
        "-C", repo, "push", "--dry-run", "--porcelain", "origin", "HEAD:refs/heads/test"
    )
    assert not git("-C", repo, "ls-remote", "origin", "refs/heads/test")
    git(
        "-C",
        repo,
        "push",
        "--atomic",
        "-u",
        "origin",
        "HEAD:refs/heads/other",
        "unrestricted",
    )
    assert (
        git("-C", repo, "rev-parse", "--abbrev-ref", "@{upstream}").strip()
        == b"origin/unrestricted"
    )
    assert (
        git(
            "-C",
            repo,
            "ls-remote",
            "origin",
            "refs/heads/other",
            "refs/heads/unrestricted",
        ).count(sha)
        == 2
    )
    git("-C", repo, "fetch", "--prune")
    git("-C", repo, "pull", "--ff-only")
    assert git("-C", repo, "status", "--porcelain") == b""
    assert b"gh-mini" in client("gh", "pr", "list", cwd=repo).stdout
    # Divergent history forces pull to consult pull.rebase and create a merge.
    (seed / "remote").write_text("remote change")
    call(GIT, "-C", seed, "add", "remote", env=ENV)
    call(GIT, "-C", seed, "commit", "-qm", "remote", env=ENV)
    call(GIT, "-C", seed, "push", "-q", "origin", "main", env=ENV)
    saved = ENV.copy()
    try:
        for name in saved:
            if name.startswith(("GIT_AUTHOR_", "GIT_COMMITTER_")):
                del ENV[name]
        (ROOT / ".gitconfig").write_text(
            "[user]\nname = Global Author\nemail = global@example.invalid\nuseConfigOnly = true\n"
            "[pull]\nrebase = false\n[credential]\nhelper = !exit 99\n[http]\nproxy = http://127.0.0.1:1\n")
        git("-C", repo, "pull", "--no-edit", "origin", "main")
        assert git("-C", repo, "log", "-1", "--format=%an/%ae/%cn/%ce").strip() == (
            b"Global Author/global@example.invalid/Global Author/global@example.invalid")
        assert len(git("-C", repo, "log", "-1", "--format=%P").split()) == 2
    finally:
        ENV.update(saved)
        (ROOT / ".gitconfig").unlink(missing_ok = True)
    print("PASS pull merge preserves global author and committer under transport isolation")
    print(
        "PASS native Git refs/SHA/upstream, SSH origin, dry-run, clone/fetch/pull, gh origin"
    )


def pod(expected):
    if "LAB_POD_BIN" in os.environ:
        runpy.run_path(str(Path(__file__).with_name("pod_lab.py")))["run"](
            PORTS, ROOT / "ca", MAPPING, expected
        )


def lost_receipt():
    # A healthy second broker is reachable. The first accepts a write and
    # closes before ack. The real client must not probe and retry elsewhere.
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(ROOT / "tls", ROOT / "tls.key")
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(10)
        listener.listen()
        conf = json.loads((ROOT / "pod").read_text())
        conf["brokers"].insert(0, f"127.0.0.1:{listener.getsockname()[1]}")
        write(ROOT / "drop", conf)

        def accept():
            for tool in ("group-probe", "gh"):
                with (
                    server.wrap_socket(listener.accept()[0], server_side=True) as s,
                    s.makefile("rb") as r,
                ):
                    n, o, e = struct.unpack(">III", r.read(12))
                    assert json.loads(r.read(n))["operation"]["tool"] == tool
                    r.read(o + e)
                    if tool == "group-probe":
                        time.sleep(6.25)  # whois, Lease and TLS can exceed the old 6s budget
                        reply = json.dumps(
                            dict(status=0, role="primary", mime="", error="")
                        ).encode()
                        s.sendall(struct.pack(">III", len(reply), 0, 0) + reply)

        before = len(Lab.grants)
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            task = pool.submit(accept)
            res = client(
                "gh", "pr", "create", "--head", "lost", "-R", REPO, conf="drop", code=77
            )
            task.result()
        assert b"receipt unknown" in res.stderr and len(Lab.grants) == before
    print("PASS delayed Probe over 6s, client never replays a write after lost reply")


def exercise():
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", PORTS[0]))
        busy.listen()
        mini = broker("mini")
        assert b"gh-mini" in client("gh", "pr", "list", "-R", REPO, conf="mini").stdout
        assert not Lab.leases

    def listening():
        try:
            return wire(PORTS[0])["role"] in ("standby", "primary")
        except ConnectionRefusedError:
            return False

    wait(listening)
    print("PASS local broker survives delayed TCP bind without claiming a Lease")
    wait(lambda: all(wire(PORTS[0], app=a["alias"])["role"] == "primary" for a in APPS))
    # Hold the next periodic GitHub call past the lab freshness window.
    Lab.slow_health = True
    assert Lab.started.wait(8)
    key = "/apis/coordination.k8s.io/v1/namespaces/lab/leases/broker-leader"
    assert set(Lab.leases) == {key}
    before = int(Lab.leases[key]["metadata"]["resourceVersion"])
    assert Lab.done.wait(4)
    Lab.slow_health = False
    assert int(Lab.leases[key]["metadata"]["resourceVersion"]) >= before + 2
    assert Lab.leases[key]["spec"]["holderIdentity"].startswith("mini-")
    assert wire(PORTS[0], app="mare")["role"] == "primary"
    for node, extra in (("air", b""), ("mini", b" ")):
        bound_token(ROOT / "next", node, "rotated", extra)
        (ROOT / "next").replace(ROOT / "mini.token")
        assert wire(PORTS[0])["role"] == "standby" and not Lab.rotated.is_set()
    bound_token(ROOT / "next", "mini", "rotated")
    (ROOT / "next").replace(ROOT / "mini.token")
    assert Lab.rotated.wait(3)
    print("PASS Lease renewal during slow health, wrong node/target rejected, hot credential replacement")
    air = broker("air")
    assert wire(PORTS[1])["role"] == "standby"
    assert wire(PORTS[0], mapping="bad")["error"]
    deploy = Path(__file__).resolve().parents[1] / "deploy"
    rules = json.loads((deploy / "tailnet.example.json").read_text())
    assert rules["grants"] == [
        dict(src=["tag:eks-worker"], dst=["tag:gh-broker"], ip=["tcp:8743"])
    ]
    assert all(
        {"tag:gh-broker:22", "tag:gh-broker:9000"} <= set(test["deny"])
        for test in rules["tests"]
    )
    assert not rules.get("acls") and not rules.get("ssh")
    print(
        "PASS isolated Grants fixture allows only broker TCP, denies SSH and sample management port"
    )
    pod("mini")
    lost_receipt()
    view = ["gh", "pr", "view", "3", "-R", REPO]
    assert b"gh-air" in client(*view, conf="air").stdout
    Lab.transient_delete = True
    attempts, minted = Lab.delete_attempts, len(Lab.tokens)
    client("gh", "pr", "create", "--head", "one", "-R", REPO)
    assert Lab.delete_attempts == attempts + 2 and len(Lab.tokens) == minted + 1
    assert Lab.proofs == set(Lab.tokens)
    assert (ROOT / "once").read_text() == "write\n"
    print("PASS transient DELETE retried, one grant and verified 401")
    # Test installation under a path containing spaces, without profile changes.
    staged = ROOT / "staged worker"
    call(deploy / "stage", BIN, staged, env=ENV)
    assert staged.stat().st_mode & 0o777 == 0o700
    if os.geteuid() == 0:
        shared = ROOT / "shared"
        call(deploy / "stage", "--shared", BIN, shared, env=ENV)
        for item in (shared, shared / "bin", shared / "worker", shared / "gh-broker"):
            assert item.stat().st_mode & 0o777 == 0o755
        print("PASS root staging for non-root worker")
    out = call(
        staged / "worker",
        ROOT / "pod",
        "mare",
        "gh",
        "pr",
        "list",
        "-R",
        REPO,
        env=dict(ENV, GH_BROKER_MODE="broker", GH_TOKEN="not-used"),
    )
    assert json.loads(out)[:2] == ["gh-mini", "mare"]
    assert b"gh version" in client("gh", "--version").stdout

    def worker(app):
        out = client(*view, app=app, managed=True)
        assert json.loads(out.stdout) == ["gh-mini", app, view[1:]]
        assert out.stderr == b"diagnostic\x00\xff\n"

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(worker, ["mare", "michiru", "mare", "michiru"]))
    assert Lab.grants[-1][1] == {"contents": "read", "pull_requests": "read"}
    n = len(Lab.grants)
    client(*view, app="", code=77)
    client(*view, app="unknown", code=77)
    client("gh", "auth", "token", code=77)
    client("gh", "pr", "merge", "1", "-R", REPO, code=77)
    client("gh", "pr", "view", "-R", "demo/not-allowed", code=77)
    client("gh", "api", "repos/demo/project", "--method", "DELETE", code=77)
    assert wire(
        PORTS[0],
        dict(
            tool="gh",
            origin=REPO,
            args=["pr", "create", "--head", "topic", "-F", "/etc/passwd"],
        ),
    )["error"]
    assert len(Lab.grants) == n
    print(
        "PASS modes, dual worker Apps, standby Unix socket, mapping, policy and file denials"
    )
    body = b"raw\x00\xff\ntext\n"
    (ROOT / "body").write_bytes(body)
    args = [
        "gh",
        "pr",
        "create",
        "--head",
        "topic",
        "--base=release/2",
        "--title",
        "exit42",
        "-R",
        REPO,
        "-F",
    ]
    for f in ("body", "-"):
        result = client(*args, f, code=42, data=body if f == "-" else b"")
        assert result.stdout.split(b"\n", 1)[1] == body
        assert json.loads(result.stdout.split(b"\n")[0])[2] == args[1:] + ["-"]
    client("gh", "pr", "view", "leak", "-R", REPO, code=77)
    Lab.bad_scope = True
    client(*view, code=77)
    Lab.bad_scope = False
    assert Lab.proofs == Lab.revoked == set(Lab.tokens)
    print(
        "PASS gh binary streams, exit 42, file and stdin, leak suppression, scope failure revocation"
    )
    test_git()
    (ROOT / "revoked").touch()
    for p in PORTS:
        try:
            wire(p)
        except (OSError, ssl.SSLError, struct.error):
            continue
        raise AssertionError("withdrawn Pod admitted")
    client(*view, code=77)
    pod("denied")
    (ROOT / "revoked").unlink()
    Lab.lease_down = True
    before_mints = len(Lab.mints)
    for a in APPS:
        assert wire(PORTS[0], app=a["alias"])["role"] == "standby"
        client(*view, app=a["alias"], code=77)
    assert len(Lab.mints) == before_mints
    client(*view, conf="air")
    Lab.lease_down = False
    wait(lambda: wire(PORTS[0])["role"] == "primary")
    print(
        "PASS withdrawn tag on both nodes, unavailable Lease fails closed, local service survives"
    )
    (ROOT / "mini-keys/2.der").unlink()
    wait(lambda: wire(PORTS[1], app="mare")["role"] == "primary")
    assert wire(PORTS[0], app="michiru")["role"] == "standby"
    assert wire(PORTS[1], app="michiru")["role"] == "primary"
    assert json.loads(client(*view, app="michiru").stdout)[:2] == ["gh-air", "michiru"]
    assert json.loads(client(*view, app="mare").stdout)[:2] == ["gh-air", "mare"]
    client(*view, app="mare", conf="mini", code=77)
    shutil.copy(ROOT / "2.der", ROOT / "mini-keys")
    print("PASS one signing loss transfers the whole group without alias substitution")
    # Return both aliases to Mini before the independent dropped-write test.
    air.terminate()
    air.wait()
    wait(lambda: all(wire(PORTS[0], app=a["alias"])["role"] == "primary" for a in APPS))
    broker("air")
    n = len(Lab.tokens)
    wire(
        PORTS[0],
        dict(
            tool="gh",
            origin=REPO,
            args=["pr", "create", "--title", "interrupt", "--head", "topic"],
        ),
        drop=True,
    )
    wait(lambda: len(Lab.proofs) == n + 1)
    mini.kill()
    mini.wait()
    wait(lambda: all(wire(PORTS[1], app=a["alias"])["role"] == "primary" for a in APPS))
    assert len(Lab.tokens) == n + 1 and (ROOT / "writes").read_text() == "write\n"
    pod("air")
    for a in APPS:
        assert json.loads(client(*view, app=a["alias"]).stdout)[:2] == [
            "gh-air",
            a["alias"],
        ]
    assert Lab.proofs == Lab.revoked == set(Lab.tokens)
    print(
        f"PASS dropped receipt executed once, failover on fresh connections, {len(Lab.proofs)} verified revocations"
    )
    settings = json.loads((ROOT / "mini.json").read_text())
    settings["verify"] = True
    write(ROOT / "mini.json", settings)
    broker("mini")
    wait(
        lambda: (ROOT / "mini.sock").is_socket() and (ROOT / "mini.sock.lock").exists()
    )
    assert wire(PORTS[0])["role"] == "standby"
    assert json.loads(client(*view).stdout)[0] == "gh-air"
    before = len(Lab.grants)
    client("gh", "pr", "create", "--head", "topic", "-R", REPO, conf="mini", code=77)
    assert len(Lab.grants) == before
    assert json.loads(client(*view, conf="mini").stdout)[0] == "gh-mini"
    print(
        "PASS crashed broker restarts as standby, verify mode denies write before mint"
    )
    attempts = Lab.delete_attempts
    Lab.lose_delete = True
    assert b"revocation unconfirmed" in client(*view, code=77).stderr
    assert len(Lab.tokens) == len(Lab.proofs) + 1
    assert Lab.delete_attempts == attempts + 3
    assert "UNCONFIRMED" in (ROOT / "log").read_text()
    Lab.lose_delete = False
    Lab.lose_proof = True
    attempts = Lab.delete_attempts
    result = client(*view, code=77)
    assert b"revocation unconfirmed" in result.stderr and not result.stdout
    assert Lab.delete_attempts == attempts + 3
    assert len(Lab.revoked) == len(Lab.proofs) + 1
    print("PASS failed DELETE or successful DELETE without 401 withholds output")


def exercise_installation():
    for p in PROCS:
        if p.poll() is None:
            p.terminate()
            p.wait()
    Lab.lose_proof = False
    assert not Lab.lookups  # Legacy clients used the installation ID endpoint.
    cfg = ROOT / "mini.json"
    settings = json.loads(cfg.read_text())

    def request(repo, alias="michiru", code=0):
        args = ["api", "--method", "GET", "repos/" + repo, "--jq", ".full_name"]
        r = client("gh", *args, app=alias, conf="mini", code=code)
        if not code:
            assert json.loads(r.stdout) == ["gh-mini", alias, args]
        else:
            assert not r.stdout

    def stop(p):
        p.terminate()
        p.wait()

    before = len(Lab.mints)
    for allowed, denied in (([], REPO), ([REPO], SECOND)):
        write(cfg, dict(settings, repos=allowed))
        mini = broker("mini")
        request(denied, code=77)
        stop(mini)
    assert len(Lab.mints) == before and not Lab.lookups
    write(cfg, dict(settings, repos="installation", verify=True,
                    commands={"gh.api": True, "gh.pr.create": True}))
    mini = broker("mini")
    request("other/project", code=77)
    request("demo-other/project", code=77)
    client("gh", "pr", "list", "-R", REPO, conf="mini", code=77)
    client("gh", "pr", "create", "--head", "topic", "-R", REPO, conf="mini", code=77)
    assert not Lab.lookups and len(Lab.mints) == before
    prior = set(Lab.tokens)
    for app, repo in [(APPS[0], SECOND), (APPS[1], REPO)]:
        request(repo, app["alias"])
        assert Lab.lookups[-1] == (app["alias"], repo)
        assert Lab.mints[-1] == (app["alias"], f"/app/installations/{app['install']}/access_tokens",
                                dict(repositories=[repo.split("/")[1]], permissions={"metadata": "read"}))
    assert len(Lab.lookups) == 2 and len(Lab.mints) == before + 2
    request(SECOND, "mare", 77)  # Same repo, different App with selected access.
    assert Lab.lookups[-1] == ("mare", SECOND)
    request("demo/missing", code=77)
    for fault in (403, 404, 503, dict(id=12), dict(app_id=2), dict(account=dict(id=98, login="Demo")),
                  dict(account=dict(id=99, login="other")), dict(suspended_at="now"),
                  dict(target_id=98), dict(repository_selection="unknown")):
        Lab.lookup_fault = fault
        n = len(Lab.lookups)
        request(SECOND, code=77)
        assert len(Lab.lookups) == n + 1
    Lab.lookup_fault = None
    assert len(Lab.mints) == before + 2
    Lab.excess_scope = True
    request(SECOND, code=77)
    Lab.excess_scope = False
    issued = set(Lab.tokens) - prior
    assert len(issued) == 3 and issued <= Lab.revoked and issued <= Lab.proofs
    stop(mini)
    write(cfg, settings)
    print("PASS explicit installation scope, per-App repo checks, owner and commands, exact grants and 3 verified 401s")


def sdk_settings():
    for node in ("mini", "air"):
        folder = ROOT / (node + "-keys")
        settings = json.loads((ROOT / (node + ".json")).read_text())
        bindings = []
        for a in APPS:
            alias = a["alias"]
            der = ROOT / f"{a['id']}.der"
            pub = call(OPENSSL, "rsa", "-inform", "DER", "-in", der,
                       "-RSAPublicKey_out", "-outform", "DER")
            pem = call(OPENSSL, "rsa", "-inform", "DER", "-in", der, "-traditional")
            (folder / alias).write_bytes(pem)
            (folder / (alias + ".problem")).write_text("")
            src = dict(region="com", organization="11111111-1111-1111-1111-111111111111",
                       project="22222222-2222-2222-2222-222222222222",
                       secret="33333333-3333-3333-3333-33333333333" + str(a["id"]),
                       public_sha256=hashlib.sha256(pub).hexdigest(),
                       machine_account="44444444-4444-4444-8444-44444444444" + ("1" if node=="mini" else "2"))
            bindings.append(dict(provider="bitwarden", alias=alias, source=src))
        yield node, folder, settings, bindings


def exercise_signers():
    # A fresh election, same protocol and mock API. Keep working fixture keys
    # for BOTH aliases so a fallback would make a negative assertion fail.
    for p in PROCS:
        if p.poll() is None:
            p.terminate()
            p.wait()
    Lab.lose_proof = False
    Lab.leases.clear()
    previous = set(Lab.tokens)
    view = ["gh", "api", "--method", "GET", f"repos/{REPO}", "--jq", ".full_name"]
    for node, folder, settings, bindings in sdk_settings():
        one, two = bindings
        if node == "mini":
            config = ROOT / "mini.json"
            for bad in (None, [], [one], [one, one], [one, dict(two, alias="extra")],
                        [one, dict(provider="keychain", alias="mare")], [one, dict(two, provider="command")], [one, dict(two, command="x")],
                        *([one, dict(two, source=dict(two["source"], **patch))] for patch in (
                            dict(secret=one["source"]["secret"]),
                            dict(public_sha256=one["source"]["public_sha256"]),
                            dict(command="x"), dict(region="custom"), dict(project="bad"),
                            dict(region="eu"), dict(organization=two["source"]["project"]),
                            dict(project=two["source"]["organization"]), dict(machine_account=two["source"]["project"]),
                            dict(token_file="/forbidden"), dict(machine_account=None),
                            dict(machine_account="not-a-uuid"), dict(public_sha256="bad")))):
                write(config, dict(settings, signers=bad))
                r = sp.run([BIN, "broker"], env=dict(ENV, GH_BROKER_CONFIG=str(config)),
                           input=frame(node), capture_output=True, timeout=3)
                assert r.returncode == 77 and not r.stdout and b"synthetic" not in r.stderr
            print("PASS explicit mappings reject null, incomplete, duplicate, unknown and command options")

        else:
            # Exercise the SDK's multiline PKCS#8 path on the standby.
            pkcs8 = call(OPENSSL, "pkcs8", "-topk8", "-nocrypt", "-in", folder / "mare")
            (folder / "mare").write_bytes(pkcs8)
        write(ROOT / (node + ".json"), dict(settings, signers=bindings, verify=True, repos="installation"))
    mini = broker("mini")
    wait(lambda: all(wire(PORTS[0], app=a["alias"])["role"] == "primary" for a in APPS))
    broker("air")
    for a in APPS:
        assert json.loads(client(*view, app=a["alias"]).stdout)[:2] == ["gh-mini", a["alias"]]
    folder = ROOT / "mini-keys"
    issue = folder / "mare.problem"
    issue.write_text("offline")
    # No local file change. The bounded hot cache must expire on its own.
    wait(lambda: wire(PORTS[1], app="mare")["role"] == "primary")
    assert wire(PORTS[0])["role"] == "standby"
    assert wire(PORTS[1])["role"] == "primary"
    assert json.loads(client(*view, app="mare").stdout)[:2] == ["gh-air", "mare"]
    print("PASS SDK outage fences both aliases on cache expiry, whole group moves to Air")
    count = len(Lab.grants)
    def restart(source="mini"):
        nonlocal mini
        mini.terminate()
        mini.wait()
        mini = broker("mini", source=source)

    def reject():
        r = client(*view, app="mare", conf="mini", code=77)
        assert not r.stdout and b"synthetic" not in r.stderr

    reject()
    for field in ("key", "id", "organization_id", "project_id", "pin", "value", "timeout"):
        issue.write_text(field)
        restart()
        reject()
    issue.write_text("")
    restart("air")
    reject()
    r = client(*view, conf="mini", code=77)
    assert not r.stdout and b"synthetic" not in r.stderr
    assert len(Lab.grants) == count
    restart()
    assert json.loads(client(*view, app="mare", conf="mini").stdout)[:2] == ["gh-mini", "mare"]
    print("PASS new broker needs fresh stdin, simulated SDK rejects wrong host credential")
    assert json.loads(client(*view, conf="mini").stdout)[:2] == ["gh-mini", "michiru"]
    assert wire(PORTS[1], app="mare")["role"] == "primary"
    mini.terminate()
    mini.wait()
    wait(lambda: wire(PORTS[1])["role"] == "primary")
    assert json.loads(client(*view).stdout) == ["gh-air", "michiru", view[1:]]
    broker("mini")
    wait(lambda: wire(PORTS[0])["role"] == "standby")
    assert json.loads(client(*view, app="mare").stdout) == ["gh-air", "mare", view[1:]]
    minted = set(Lab.tokens) - previous
    assert len(minted) == 7 and minted <= Lab.revoked and minted <= Lab.proofs
    print("PASS metadata, pin, credential, timeout and PEM failures deny, no fallback, 7 verified 401s")
    Lab.lose_proof = True
    r = client(*view, app="mare", code=77)
    assert not r.stdout and b"revocation unconfirmed" in r.stderr
    assert not any(x in (ROOT / "log").read_bytes() for x in
                   (b"PRIVATE KEY", b"synthetic-control", b"synthetic-mini", b"synthetic-air", b"ghs_"))
    print("PASS missing 401 withholds SDK-backed result, no sensitive output")


def exercise_userspace():
    """Exercise the deployment pipe and actual worker via a loopback-only nc double."""
    from unittest.mock import patch
    deploy = Path(__file__).resolve().parents[1] / "deploy"
    launch = runpy.run_path(str(deploy / "launch.py"))["launch"]
    for node, _, cfg, signers in sdk_settings():
        write(ROOT / (node + ".json"), dict(cfg, signers=signers, verify=True,
              repos="installation", commands={"gh.api": True}, local_commands={"gh.api": False},
              tag="tag:eks-worker"))
    who = ROOT / "tailscale"
    who.write_text(who.read_text().replace("tag:eks", "tag:eks-worker"))
    script(ROOT / "labnc", """import sys,socket,threading,pathlib,json
d=pathlib.Path(__file__).parent
assert sys.argv[1]=='--socket='+str(d/'lab.sock')
if sys.argv[2:]==['status','--json']:
    tags=json.loads((d/'tags').read_text())
    print(json.dumps(dict(BackendState='Running', Self=dict(Tags=tags,Online=True,ExitNodeOption=False))))
    sys.exit()
assert sys.argv[2:4]==['nc','127.0.0.1'] and int(sys.argv[4]) in %r
with socket.socket(fileno=0) as pipe,socket.create_connection(('127.0.0.1',int(sys.argv[4])),timeout=8) as tcp:
    def relay(a,b):
        try:
            while block:=a.recv(65536):b.sendall(block)
        finally:b.shutdown(socket.SHUT_WR)
    threading.Thread(target=relay,args=(pipe,tcp),daemon=True).start()
    relay(tcp,pipe)
""" % PORTS)
    pod = ROOT / "pod"
    dial = dict(cli=str(ROOT / "labnc"), socket=str(ROOT / "lab.sock"), tag="tag:eks-worker")
    write(pod, dict(json.loads(pod.read_bytes()), userspace=dial))
    original = pod.read_bytes()
    shutil.copy2(deploy / "worker", ROOT / "worker")
    (ROOT / "bin").mkdir()
    for tool in ("gh", "git"):
        (ROOT / "bin" / tool).symlink_to(BIN)
    apps = ("michiru", "mare")

    def start(name):
        value = bytearray(frame(name)[2:])
        popen = sp.Popen
        with (ROOT / "log").open("ab") as log:
            with patch.object(sp, "Popen", lambda *a, **kw: popen(*a, stderr=log, **kw)):
                proc = launch(BIN, ROOT / (name + ".json"), value)
        PROCS.append(proc)
        assert not any(value)
        return proc

    def roles(index, expected):
        try:
            return all(wire(PORTS[index], app=a)["role"] == expected for a in apps)
        except (OSError, struct.error):
            return False

    def holder(name):
        with Lab.lock:
            (key, row), = Lab.leases.items()
            assert key.endswith("/leases/broker-leader")
            assert row["spec"]["holderIdentity"].startswith(name + "-")
            return int(row["metadata"]["resourceVersion"])

    def request(app, host=None):
        args = ["api", "--method", "GET", "repos/demo/project", "--jq", ".full_name"]
        r = sp.run([ROOT / "worker", pod, app, "gh", *args], env=ENV, cwd=ROOT,
                   stdin=sp.DEVNULL, capture_output=True, timeout=20)
        assert b"ghs_" not in r.stdout + r.stderr
        if not host:
            assert r.returncode and not r.stdout
            return r.stderr
        assert r.returncode == 0 and json.loads(r.stdout) == ["gh-" + host, app, args]

    mini = start("mini")
    wait(lambda: roles(0, "primary"))
    air = start("air")
    wait(lambda: roles(1, "standby"))
    before = holder("mini")
    for tags in ([], ["tag:other"], ["tag:eks-worker", "tag:other"]):
        write(ROOT / "tags", tags)
        request("mare")
        assert not Lab.mints
    write(ROOT / "tags", ["tag:eks-worker"])
    print("PASS missing, wrong, extra tags rejected before issuance")
    fault = ROOT / "whois-fault"
    for mode in ("gui", "error", "wrong-tag"):
        fault.write_text(mode)
        for port_number in PORTS:
            try:
                wire(port_number)
            except (OSError, struct.error):
                continue
            raise AssertionError("invalid whois admitted")
        request("mare")
        assert not Lab.mints
    fault.unlink()
    assert roles(0, "primary") and roles(1, "standby")
    print("PASS deployment environment forces CLI only for whois, rejects GUI, failed status and wrong tag")
    for app in apps:
        request(app, "mini")
    Lab.lease_down = True
    wait(lambda: roles(0, "standby"))
    request("mare")
    assert len(Lab.mints) == 2
    mini.terminate()
    mini.wait(timeout=5)
    Lab.lease_down = False
    wait(lambda: roles(1, "primary"))
    after = holder("air")
    assert after > before
    for app in apps:
        request(app, "air")
    assert len(Lab.tokens) == len(Lab.mints) == Lab.delete_attempts == 4
    assert set(Lab.tokens) == Lab.revoked == Lab.proofs
    assert [a for a, _, _ in Lab.mints] == list(apps * 2)
    assert all(g == dict(repositories=["project"], permissions={"metadata": "read"})
               for _, _, g in Lab.mints)
    print("PASS single Lease loss fenced, same worker both Apps Mini then Air, four mock 401s")
    mini = start("mini")
    wait(lambda: roles(0, "standby"))
    time.sleep(5)
    assert roles(0, "standby") and roles(1, "primary") and holder("air") > after
    assert original == pod.read_bytes() and air.poll() is None and mini.poll() is None
    Lab.lose_proof = True
    assert b"revocation unconfirmed" in request("mare")
    assert len(Lab.mints) == 5 and Lab.delete_attempts == 7 and len(Lab.proofs) == 4
    log = (ROOT / "log").read_bytes()
    assert not any(t in log for t in (b"ghs_", b"synthetic-", b"PRIVATE KEY"))
    for app in apps:
        assert log.count(f"revoked=401 app=demo-{app} repo=demo/project command=gh.api".encode()) == 2
    print("PASS Mini rejoined standby, missing proof withheld output without replay")


with tempfile.TemporaryDirectory(
    prefix="gb.", dir=Path(sys.argv[2]).resolve()
) as directory:
    ROOT = Path(directory)
    ENV = dict(
        HOME=directory,
        TMPDIR=directory,
        PATH="/usr/bin:/bin",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_AUTHOR_NAME="Demo",
        GIT_AUTHOR_EMAIL="demo@example.invalid",
        GIT_COMMITTER_NAME="Demo",
        GIT_COMMITTER_EMAIL="demo@example.invalid",
    )
    PROCS = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Lab)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        configure(server)
        if sys.argv[3:] == ["--group-only"]:
            exercise_userspace()
        else:
            exercise()
            exercise_installation()
            exercise_signers()
    finally:
        for p in PROCS:
            if p.poll() is None:
                p.terminate()
            p.wait()
        server.shutdown()
        server.server_close()
    assert "ghs_" not in (ROOT / "log").read_text()
