"""Foreground deployment supervisor. Owned child only, explicit drained restarts, no RPC."""
import fcntl
import os
from pathlib import Path
import resource
import signal
import stat
import time
from contextlib import contextmanager


def require(ok):
    if not ok:
        raise RuntimeError("session gate failed")


def directory(root):
    root = Path(root)
    m = root.lstat()
    require(root.is_absolute() and root.resolve() == root and stat.S_ISDIR(m.st_mode)
            and m.st_uid == os.getuid() and stat.S_IMODE(m.st_mode) == 0o700)
    return root


@contextmanager
def lock(root):
    fd = os.open(directory(root) / "lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as f:
        m = os.fstat(fd)
        require(stat.S_ISREG(m.st_mode) and m.st_nlink == 1 and m.st_uid == os.getuid()
                and not m.st_mode & 0o077)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def atomic(root, value):
    tmp = root / "state.new"
    with tmp.open("x") as f:
        f.write(value + "\n")
    tmp.replace(root / "state")


def status(root):
    try:
        with lock(root):
            return "stopped"
    except BlockingIOError:
        value = (root / "state").read_text().strip()
        require(value in {"starting", "running", "paused", "stopping"})
        return value


def request(root, op):
    require(op in {"pause", "resume", "restart", "stop"})
    current = status(root)
    require((op in {"pause", "restart"} and current == "running") or
            (op == "resume" and current == "paused") or
            (op == "stop" and current in {"running", "paused"}))
    # Link a complete message. Never overwrite a pending command.
    tmp = root / ("cmd-" + str(os.getpid()))
    with tmp.open("x") as f:
        f.write(op)
    try:
        os.link(tmp, root / "pending")
    finally:
        tmp.unlink()


class Session:
    def __init__(self, root, expires, check, refresh, receive, launch, ready, drained):
        self.root = directory(root)
        self.expires = expires
        self.deadline = time.monotonic() + expires - time.time()
        self.check, self.refresh, self.receive = check, refresh, receive
        self.launch, self.ready, self.drained = launch, ready, drained
        self.child = None
        self.cancelled = False

    def expired(self):
        return self.cancelled or time.time() >= self.expires or time.monotonic() >= self.deadline

    def stop(self):
        if self.child is not None and self.child.poll() is None:
            self.child.terminate()
            self.child.wait(timeout=15)
        self.child = None

    def spawn(self, data):
        atomic(self.root, "starting")
        self.check()
        require(not self.expired())
        buf = bytearray(data)
        try:
            self.child = self.launch(buf)
        finally:
            buf[:] = bytes(len(buf))
        self.ready(self.child)
        require(self.child.poll() is None and not self.expired())
        atomic(self.root, "running")

    def run(self):
        os.umask(0o077)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        def end(*_):
            self.cancelled = True
        with lock(self.root):
            pending = self.root / "pending"
            require(not pending.exists() and not self.expired())
            atomic(self.root, "starting")
            handlers = {sig: signal.signal(sig, end) for sig in
                        (signal.SIGHUP, signal.SIGTERM, signal.SIGINT)}
            data = None
            try:
                self.check()
                self.refresh()
                due = time.monotonic() + 300
                require(not self.expired())
                data = self.receive(self.expired)
                require(isinstance(data, bytearray) and 1 <= len(data) <= 4096)
                self.spawn(data)
                while not self.expired():
                    require(self.child is None or self.child.poll() is None)
                    if pending.exists():
                        op = pending.read_text()
                        pending.unlink()
                        require(op in {"pause", "resume", "restart", "stop"})
                        if op != "resume":
                            if self.child is not None and self.drained(self.child) is not True:
                                print("Busy or drain not confirmed. Command refused.", flush=True)
                                continue
                            self.stop()
                            if op == "stop":
                                return
                            atomic(self.root, "paused")
                        if op in {"resume", "restart"}:
                            require(self.child is None)
                            self.refresh()
                            due = time.monotonic() + 300
                            self.spawn(data)
                    if time.monotonic() >= due:
                        self.check()
                        self.refresh()
                        due = time.monotonic() + 300
                    time.sleep(.25)
            finally:
                if isinstance(data, bytearray):
                    data[:] = bytes(len(data))
                try:
                    self.stop()
                finally:
                    for sig, old in handlers.items():
                        signal.signal(sig, old)
