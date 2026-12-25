"""Collect the locked target's normal dependencies and the static runtime notices."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def crates(target):
    # Metadata alone also lists optional dependencies that are not enabled.
    metadata = json.loads(output("cargo", "metadata", "--locked", "--offline",
                                 "--format-version", "1", "--filter-platform", target))
    tree = output("cargo", "tree", "--locked", "--offline", "--target", target,
                  "--edges", "normal,no-proc-macro", "--prefix", "none", "--format", "{p}")
    labels = {tuple(line.split()[:2]) for line in tree.splitlines()}
    packages = {}
    for package in metadata["packages"]:
        key = (package["name"], "v" + package["version"])
        if key not in labels:
            continue
        if key in packages:
            raise ValueError(f"ambiguous Cargo package {key}")
        packages[key] = package
    if labels != packages.keys():
        raise ValueError(f"missing Cargo metadata for {labels - packages.keys()}")
    for _, package in sorted(packages.items()):
        if package["id"] != metadata["resolve"]["root"]:
            yield package


def source_notices(root):
    # Keep complete license comments, including additional attributions and
    # redistribution terms that are absent from the crate-level license.
    headers = set()
    for folder in ("src", "crypto", "include"):
        for path in (root / folder).rglob("*"):
            if path.suffix not in {".rs", ".c", ".h", ".S", ".inl", ".asm"}:
                continue
            text = path.read_text(encoding="utf-8")
            header = re.match(r"/\*.*?\*/|(?://[^\n]*(?:\n|$))+", text, re.S)
            if header and any(term in header[0] for term in (
                "Permission to use, copy", "Redistributions in binary form", "Permission is hereby granted"
            )):
                headers.add(header[0].rstrip("\n"))
    return sorted(headers)


def notices(target):
    for package in crates(target):
        name = package["name"]
        root = Path(package["manifest_path"]).parent
        files = sorted(p for p in root.rglob("*") if p.is_file() and
                       p.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT")))
        if package["license_file"]:
            files = sorted(set(files) | {Path(package["license_file"])})
        if not any(p.parent == root and p.stat().st_size for p in files):
            raise ValueError(f"check license files for {name}")
        yield f"=== {name} {package['version']} ({package['license'] or 'see license file'}) ==="
        headers = source_notices(root)
        if name == "ring" and not any("Permission to use, copy" in h for h in headers):
            raise ValueError("check ring ISC source notices")
        yield from headers
        for path in files:
            yield f"--- {path.relative_to(root)} ---\n{path.read_text(encoding='utf-8')}"


target, destination = sys.argv[1:]
folder = Path(destination)
folder.mkdir()
(folder / "crates.txt").write_text("\n\n".join(notices(target)) + "\n", encoding="utf-8")
# Rust ships a library-only inventory. Its self-contained musl and unwind
# libraries also need their upstream notices (see deploy/LINUX.md).
docs = Path(output("rustc", "--print", "sysroot")) / "share/doc/rust"
shutil.copyfile(docs / "COPYRIGHT-library.html", folder / "COPYRIGHT-library.html")
for name in ("musl-1.2.5-COPYRIGHT", "libunwind-LICENSE.txt"):
    shutil.copyfile(Path("deploy/linux-licenses") / name, folder / name)
