"""Check Helm offline. Only --published-digest uses GHCR and creates a disposable kind cluster."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NAME = "gh-broker-election"
CHART = ROOT / "charts" / NAME
OCI = "oci://ghcr.io/aehrt55/orca-token-broker/" + NAME
VERSION = re.search(r"^version: ([0-9.]+)$", (CHART / "Chart.yaml").read_text(), re.M)[1]
RBAC = "rbac.authorization.k8s.io"
SAMPLE = dict(aliases=["michiru", "mare"], groups=["gh-broker-orchard-dev-north", "gh-broker-orchard-dev-south"])


def check(objects, ns, values, live=False):
    leases = sorted("gh-broker-" + a for a in values["aliases"])
    groups = sorted(values["groups"])
    assert len(objects) == len(leases) + 1 + len(groups)
    indexed = {(obj["kind"], obj["metadata"]["name"]): obj for obj in objects}
    assert len(indexed) == len(objects)
    assert all(obj["metadata"]["namespace"] == ns for obj in objects)
    for name in leases:
        row = indexed["Lease", name]
        assert row["apiVersion"] == "coordination.k8s.io/v1"
        assert row["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"
        if not live:
            assert set(row) == {"apiVersion", "kind", "metadata"}  # No spec, even an empty one.
    role = indexed["Role", NAME]
    assert role["apiVersion"] == RBAC + "/v1"
    assert role["rules"] == [dict(apiGroups=["coordination.k8s.io"], resources=["leases"],
                                  resourceNames=leases, verbs=["get", "update"])]
    for group in groups:
        binding = indexed["RoleBinding", group]
        assert binding["apiVersion"] == RBAC + "/v1"
        assert binding["roleRef"] == dict(apiGroup=RBAC, kind="Role", name=NAME)
        assert binding["subjects"] == [dict(apiGroup=RBAC, kind="Group", name=group)]
    return indexed


def offline(run, chart):
    def template(ns, values, *options):
        flags = ["--namespace", ns, "--values", "-"]
        data = json.dumps(values).encode()
        run("helm", "lint", "--strict", chart, *flags, data=data)
        raw = run("helm", "template", NAME, chart, *flags, *options, data=data)
        objects = json.loads(run("yq", "eval-all", "-o=json", "-I=0", "[.]", "-", data=raw))
        return check(objects, ns, values)

    run("helm", "lint", "--strict", chart)
    raw = run("helm", "template", NAME, chart, "--namespace", "no-grants")
    defaults = json.loads(run("yq", "eval-all", "-o=json", "-I=0", "[.]", "-", data=raw))
    check(defaults, "no-grants", dict(aliases=["example"], groups=[]))
    for ns, values in [("orchard-election", SAMPLE),
                       ("delta-lease", dict(aliases=["build", "docs", "review"],
                                            groups=["gh-broker-delta-a", "gh-broker-delta-b"]))]:
        install = template(ns, values)
        upgrade = template(ns, dict(values, groups=values["groups"][1:]), "--is-upgrade")
        for key, obj in install.items():
            if key[0] == "Lease":
                assert obj == upgrade[key]
        print("PASS lint and template", ns, "exact RBAC, suspension, unchanged Lease metadata without spec")
    for bad in (dict(groups=["system:authenticated"]), dict(groups=SAMPLE["groups"] * 2),
                dict(groups=[SAMPLE["groups"][0]] * 2), dict(aliases=["a", "a"]),
                dict(aliases=[]), dict(aliases=["*"]), dict(namespace="other"), dict(extra=True)):
        try:
            run("helm", "template", NAME, chart, "-f", "-", data=json.dumps(bad).encode())
        except subprocess.CalledProcessError:
            continue
        raise AssertionError("Invalid values accepted")
    print("PASS broad grants, duplicates, empty or wildcard aliases and unknown fields rejected")


def published(run, home, digest):
    # Resolve the release by version, verify the registry manifest digest, then
    # install from GHCR by that exact digest. Never install from the pulled file.
    result = run("helm", "pull", OCI, "--version", VERSION, "--destination", home, combine=True)
    if b"Digest: " + digest.encode() not in result:
        raise RuntimeError("Published manifest digest did not match the release")
    offline(run, home / f"{NAME}-{VERSION}.tgz")
    cluster = "election-" + secrets.token_hex(6)
    context = "kind-" + cluster
    ns = "chart-acceptance"
    ref = OCI + "@" + digest

    def kube(*args):
        return run("kubectl", "--context", context, "-n", ns, *args)

    def resources(values):
        data = kube("get", "roles,rolebindings,leases", "-o", "json")
        return check(json.loads(data)["items"], ns, values, live=True)

    print("Creating isolated kind cluster", cluster, flush=True)
    try:
        run("kind", "create", "cluster", "--name", cluster, "--wait", "120s")
        run("helm", "install", NAME, ref, "--kube-context", context, "--namespace", ns,
            "--create-namespace", "-f", "-", data=json.dumps(SAMPLE).encode())
        resources(SAMPLE)
        spec = dict(holderIdentity="synthetic", leaseDurationSeconds=20,
                    renewTime="2026-01-01T00:00:00.000000Z", leaseTransitions=3)
        lease = "gh-broker-" + SAMPLE["aliases"][0]
        kube("patch", "lease", lease, "--type=merge", "-p", json.dumps(dict(spec=spec)))
        before = json.loads(kube("get", "lease", lease, "-o", "json"))
        reduced = dict(SAMPLE, groups=SAMPLE["groups"][1:])
        run("helm", "upgrade", NAME, ref, "--kube-context", context, "--namespace", ns,
            "--reset-values", "-f", "-", data=json.dumps(reduced).encode())
        after = resources(reduced)["Lease", lease]
        assert before["metadata"]["uid"] == after["metadata"]["uid"]
        assert before["spec"] == after["spec"] and after["spec"]["holderIdentity"] == "synthetic"
        run("helm", "uninstall", NAME, "--kube-context", context, "--namespace", ns)
        left = json.loads(kube("get", "roles,rolebindings,leases", "-o", "json"))["items"]
        assert sorted((obj["kind"], obj["metadata"]["name"]) for obj in left) == sorted(
            ("Lease", "gh-broker-" + a) for a in SAMPLE["aliases"])
        print("PASS anonymous GHCR install, RBAC, live Lease upgrade and removal of grants", VERSION, digest)
    finally:
        run("kind", "delete", "cluster", "--name", cluster)
        assert cluster not in run("kind", "get", "clusters").decode().splitlines()
        print("Removed isolated kind cluster", cluster)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("scratch", type=Path)
    parser.add_argument("--published-digest")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run with assertions enabled")
    if args.published_digest and not re.fullmatch("sha256:[0-9a-f]{64}", args.published_digest):
        parser.error("Expected the full OCI manifest digest from helm push")
    with tempfile.TemporaryDirectory(dir=args.scratch.resolve()) as tmp:
        home = Path(tmp)
        tools = home / "bin"
        tools.mkdir()
        for name in ["helm", "yq"] + (["docker", "kubectl", "kind"] if args.published_digest else []):
            binary = shutil.which(name)
            if not binary:
                parser.error("Required tool not found: " + name)
            (tools / name).symlink_to(Path(binary).absolute())
        # No inherited config, credential helpers, kube context, or registry tokens.
        env = dict(HOME=tmp, PATH=str(tools), TMPDIR=tmp, KUBECONFIG=str(home / "kubeconfig"),
                   HELM_REGISTRY_CONFIG=str(home / "registry.json"), HELM_DATA_HOME=str(home / "data"),
                   HELM_CONFIG_HOME=str(home / "config"), HELM_CACHE_HOME=str(home / "cache"),
                   DOCKER_CONFIG=str(home / "docker"), KIND_EXPERIMENTAL_PROVIDER="docker")
        if args.published_digest and "DOCKER_HOST" in os.environ:
            if not os.environ["DOCKER_HOST"].startswith("unix:///"):
                parser.error("Only local Docker sockets are supported")
            env["DOCKER_HOST"] = os.environ["DOCKER_HOST"]

        def run(*cmd, data=None, combine=False):
            p = subprocess.run(cmd, input=data, cwd=tmp, env=env, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT if combine else subprocess.PIPE, timeout=300)
            if p.returncode and cmd[1] != "template":
                print(cmd[0], cmd[1], "failed:", (p.stderr or p.stdout).decode()[-600:])
            p.check_returncode()
            return p.stdout

        if args.published_digest:
            published(run, home, args.published_digest)
        else:
            offline(run, CHART)


if __name__ == "__main__":
    main()
