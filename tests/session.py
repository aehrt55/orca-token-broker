"""No network or key material. Isolate the session and test each command and failure."""
import os
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

os.umask(0o077)
api = runpy.run_path(str(Path(__file__).resolve().parents[1] / "deploy/session.py"))
Session, status, request = (api[k] for k in ("Session", "status", "request"))

class Child:
    done = None
    def poll(self):
        return self.done
    def terminate(self):
        self.done = -15
    def wait(self, timeout):
        assert self.done == -15

def run(root, mode):
    copies, children, refreshes = [], [], []
    input_data = bytearray(b"synthetic-only")
    def launch(buf):
        assert buf == b"synthetic-only"
        copies.append(buf)
        children.append(Child())
        return children[-1]
    def renew():
        refreshes.append(1)
        if mode == "refresh-failure" and len(refreshes) == 2:
            raise RuntimeError()
    def tick(_):
        nonlocal now
        assert status(root) == ("running" if children[-1].done is None else "paused")
        if mode == "normal":
            request(root, next(cmds))
        elif mode == "child-failure":
            children[-1].done = 1
        elif mode == "logout":
            s.cancelled = True
        else:
            now += 301
    checks = iter([False,True,True,True])
    cmds = iter(["stop","pause", "resume", "restart", "stop"])
    now = 0
    with patch("time.sleep",tick), patch("time.monotonic",lambda:now), patch("time.time",lambda:now):
        s = Session(root, 600, lambda:None, renew, lambda _:input_data, launch,
                    lambda c:None, lambda c:next(checks))
        try:
            s.run()
        except RuntimeError:
            assert mode in ("refresh-failure", "child-failure")
        else:
            assert mode not in ("refresh-failure", "child-failure")
    assert all(not any(b) for b in copies+[input_data])
    assert status(root) == "stopped" and all(c.done is not None for c in children)
    assert len(children) == (3 if mode == "normal" else 1)
    assert all(b"synthetic-only" not in p.read_bytes() for p in root.iterdir())
    print("PASS session", mode)

with TemporaryDirectory(dir=sys.argv[1]) as path:
    for case in ("normal", "refresh-failure", "child-failure", "expiry", "logout"):
        run(Path(path),case)
