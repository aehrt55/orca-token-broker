"""Consume short-lived EKS ExecCredential JSON on stdin. Never print credentials."""
import datetime as dt
import json
import os
from pathlib import Path
import stat
import sys
import tempfile


def install(path, raw):
    directory = path.parent.lstat()
    if (not path.is_absolute() or not stat.S_ISDIR(directory.st_mode)
            or directory.st_uid != os.geteuid() or directory.st_mode & 0o077):
        raise ValueError("private directory required")
    doc = json.loads(raw)
    if doc["kind"] != "ExecCredential":
        raise ValueError("expected ExecCredential")
    expires = dt.datetime.fromisoformat(doc["status"]["expirationTimestamp"])
    remaining = (expires - dt.datetime.now(dt.timezone.utc)).total_seconds()
    token = doc["status"]["token"]
    if not (300 < remaining <= 3600 and isinstance(token, str)
            and token.startswith("k8s-aws-v1.") and 11 < len(token) <= 65536
            and token.isascii() and token.isprintable() and " " not in token):
        raise ValueError("invalid short-lived EKS credential")
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            temp = Path(f.name)
            os.fchmod(f.fileno(), 0o600)
            f.write(token.encode("ascii"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    finally:
        if temp:
            temp.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        data = sys.stdin.buffer.read(131073)
        if len(sys.argv) != 2 or len(data) > 131072:
            raise ValueError()
        install(Path(sys.argv[1]), data)
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError):
        sys.exit("Lease credential refresh failed")
