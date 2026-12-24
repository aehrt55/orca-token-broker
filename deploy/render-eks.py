"""Offline renderer for standalone installations. Read DescribeCluster on stdin."""
import json
import os
from pathlib import Path
import runpy
import sys

# Share the exact Mac target and ARN checks without installing a Python package.
checks = runpy.run_path(Path(__file__).with_name("refresh-lease.py"))
require = checks["require"]


def render(source, cluster, out):
    settings = dict(source)
    anchors = settings.pop("anchors")
    require(set(settings) == {"cluster", "region", "account", "namespace", "aliases"})
    require(len(anchors) == len(set(anchors.values())) == 2)
    require(cluster["accessConfig"]["authenticationMode"] in ("API", "API_AND_CONFIG_MAP"))
    t = dict(settings, url=cluster["endpoint"], ca=cluster["certificateAuthority"]["data"])
    checks["validate_cluster"](t, cluster)
    for node, anchor in anchors.items():
        checks["validate_target"](t, node)
        checks["validate_arn"](t, "trust-anchor", anchor)
    ns = t["namespace"]
    role = "gh-broker-election"
    rbac = "rbac.authorization.k8s.io"
    leases = ["gh-broker-" + a for a in t["aliases"]]
    files = {"target.json": t}
    objects = [dict(kind="Lease", apiVersion="coordination.k8s.io/v1",
                    metadata=dict(namespace=ns, name=n)) for n in leases]
    objects.append(dict(kind="Role", apiVersion=rbac + "/v1", metadata=dict(namespace=ns, name=role),
                        rules=[dict(apiGroups=["coordination.k8s.io"], resources=["leases"],
                                    verbs=["get", "update"], resourceNames=leases)]))
    for node, anchor in anchors.items():
        name = checks["machine_name"](t, node)
        files["node-" + node + ".json"] = dict(node=node, subject=name, group=name, anchor=anchor,
                                     role="arn:aws:iam::" + t["account"] + ":role/" + name)
        files["node-" + node + ".trust.json"] = dict(Version="2012-10-17", Statement=[dict(
            Effect="Allow", Principal=dict(Service="rolesanywhere.amazonaws.com"),
            Action=["sts:AssumeRole", "sts:SetSourceIdentity", "sts:TagSession"],
            Condition=dict(ArnEquals={"aws:SourceArn": anchor}, StringEquals={
                "aws:SourceAccount": t["account"], "aws:PrincipalTag/x509Subject/CN": name}))])
        objects.append(dict(kind="RoleBinding", apiVersion=rbac + "/v1",
                            metadata=dict(namespace=ns, name=name),
                            roleRef=dict(apiGroup=rbac, kind="Role", name=role),
                            subjects=[dict(apiGroup=rbac, kind="Group", name=name)]))
    files["election.json"] = dict(kind="List", apiVersion="v1", items=objects)
    out.mkdir(mode=0o700)
    for name, data in files.items():
        (out / name).write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        _, source, out = sys.argv
        render(json.loads(Path(source).read_bytes()), json.load(sys.stdin)["cluster"], Path(out))
    except Exception:
        sys.exit("EKS render failed. Check inputs and use a new output directory.")
