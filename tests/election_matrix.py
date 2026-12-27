"""Offline EKS metadata -> two principals -> namespaced Helm resources, no cluster."""
import base64
import json
from pathlib import Path
import runpy
import ssl
import subprocess
import sys
import tempfile

repo = Path(__file__).resolve().parents[1]
deploy = repo / "deploy"
render = runpy.run_path(str(deploy / "render-eks.py"))["render"]
example = json.loads((deploy / "eks.example.json").read_bytes())
ca = ssl.DER_cert_to_PEM_cert(ssl.create_default_context().get_ca_certs(binary_form=True)[0])
assert __debug__ and len(sys.argv) == 2
with tempfile.TemporaryDirectory(dir=sys.argv[1]) as d:
    for region, cluster, namespace in [
        ("eu-west-1", "orchard-dev", "orchard-election"),
        ("ap-northeast-1", "other-staging", "election-qa"),
        ("ap-east-2", "Lab_Cluster" + "a" * 88, "review-106"),
    ]:
        anchors = {n: a.replace(example["region"], region) for n, a in example["anchors"].items()}
        cfg = dict(example, region=region, cluster=cluster, namespace=namespace, anchors=anchors)
        data = dict(name=cluster, status="ACTIVE", accessConfig=dict(authenticationMode="API"),
                    arn="arn:aws:eks:{region}:{account}:cluster/{cluster}".format(**cfg),
                    endpoint="https://test.invalid",
                    certificateAuthority=dict(data=base64.b64encode(ca.encode()).decode()))
        out = Path(d) / region
        for bad in (dict(cfg, region="us-east-1"), dict(cfg, namespace="Wrong/NS"),
                    dict(cfg, anchors=dict(anchors, north=anchors["south"])),
                    dict(cfg, lease_name="gh-broker-apple"), dict(cfg, aliases=["apple"])):
            try:
                render(bad, data, out)
            except ValueError:
                assert not out.exists()
            else:
                raise AssertionError("accepted mismatched election target")
        render(cfg, data, out)
        target = json.loads((out / "target.json").read_bytes())
        assert all(target[k] == cfg[k] for k in cfg if k != "anchors")
        groups = set()
        for node, arn in anchors.items():
            spec = json.loads((out / f"node-{node}.json").read_bytes())
            assert spec["anchor"] == arn and spec["subject"] == spec["group"]
            assert len(spec["subject"]) <= 64 and spec["role"].endswith("/" + spec["group"])
            groups.add(spec["group"])
        assert len(groups) == 2
        chart = repo / "charts/gh-broker-election"
        manifest = subprocess.check_output(["helm", "template", "offline", chart, "-n", namespace,
                                            "-f", out / "election.values.json"])
        rows = subprocess.check_output(["yq", "-o=json", "-I=0", ".", "-"], input=manifest)
        lease, role, *bindings = sorted(map(json.loads, rows.splitlines()), key=lambda r: r["kind"])
        assert all(r["metadata"]["namespace"] == namespace for r in [lease, role, *bindings])
        assert lease["kind"] == "Lease" and lease["metadata"]["name"] == "broker-leader"
        assert "spec" not in lease and role["kind"] == "Role"
        assert role["rules"] == [dict(apiGroups=["coordination.k8s.io"], resources=["leases"],
                                     resourceNames=["broker-leader"], verbs=["get", "update"])]
        assert len(bindings) == 2
        for binding in bindings:
            assert binding["kind"] == "RoleBinding"
            assert binding["roleRef"]["name"] == role["metadata"]["name"]
            subject, = binding["subjects"]
            assert subject["kind"] == "Group"
            groups.remove(subject["name"])
        assert not groups
        print("PASS", region, namespace, "single Lease, 2 groups, scoped RBAC, 5 rejected inputs")
