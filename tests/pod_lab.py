"""Optional networkless Docker client against the two macOS lab brokers.
The pipe carries encrypted TLS bytes to two fixed listeners. No other route.
"""

import concurrent.futures
import json
import os
import socket
import struct
import subprocess as sp
import sys
import threading
from pathlib import Path

HEADER = struct.Struct(">III")
LOCK = threading.Lock()


def forward(sock, output, node, channel):
    with sock:
        while True:
            try:
                data = sock.recv(65536)
            except OSError:
                data = b""
            with LOCK:
                output.write(HEADER.pack(node, channel, len(data)) + data)
                output.flush()
            if not data:
                return


def receive(source, output, channels, ports=None):
    while raw := source.read(HEADER.size):
        node, channel, n = HEADER.unpack(raw)
        assert node in (0, 1) and n <= 65536
        data = source.read(n)
        if channel not in channels and ports:
            try:
                sock = socket.create_connection(("127.0.0.1", ports[node]), timeout=10)
            except OSError:
                channels[channel] = None
                with LOCK:
                    output.write(HEADER.pack(node, channel, 0))
                    output.flush()
                continue
            channels[channel] = sock
            threading.Thread(
                target=forward, args=(sock, output, node, channel), daemon=True
            ).start()
        sock = channels[channel]
        if sock:
            try:
                if data:
                    sock.sendall(data)
                else:
                    sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass


def run(ports, ca, mapping, expected):
    image = os.environ["LAB_POD_IMAGE"]
    binary = Path(os.environ["LAB_POD_BIN"]).resolve()
    cmd = [
        "docker",
        "run",
        "--pull=never",
        "--rm",
        "--network",
        "none",
        "-i",
        "--tmpfs",
        "/lab:exec,mode=0700",
        "-v",
        f"{binary}:/gh-broker:ro",
        "-v",
        f"{ca}:/ca:ro",
        "-v",
        f"{Path(__file__).resolve()}:/pod.py:ro",
        image,
        "python3",
        "-IB",
        "/pod.py",
        mapping,
        expected,
    ]
    with sp.Popen(cmd, stdin=sp.PIPE, stdout=sp.PIPE) as p:
        receive(p.stdout, p.stdin, {}, ports)
        assert p.wait(timeout=10) == 0
    print("PASS isolated Linux worker pair -> Mac", expected)


def pod(mapping, expected):
    sockets = {}
    next_id = iter(range(100))

    def accept(listener, node):
        while True:
            sock, _ = listener.accept()
            channel = next(next_id)
            sockets[channel] = sock
            threading.Thread(
                target=forward,
                args=(sock, sys.stdout.buffer, node, channel),
                daemon=True,
            ).start()

    addresses = []
    for i in (0, 1):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        addresses.append("127.0.0.1:" + str(listener.getsockname()[1]))
        threading.Thread(target=accept, args=(listener, i), daemon=True).start()
    threading.Thread(
        target=receive,
        args=(os.fdopen(os.dup(0), "rb"), sys.stdout.buffer, sockets),
        daemon=True,
    ).start()
    Path("/lab/config").write_text(
        json.dumps(
            dict(
                brokers=addresses,
                ca="/ca",
                mapping=mapping,
                git="/usr/bin/git",
                gh="/usr/bin/gh",
                scratch="/lab",
            )
        )
    )
    Path("/lab/gh").symlink_to("/gh-broker")

    def worker(app):
        result = sp.run(
            ["/lab/gh", "pr", "list", "-R", "demo/project"],
            timeout=20,
            stdin=sp.DEVNULL,
            env=dict(
                GH_BROKER_CONFIG="/lab/config",
                GH_BROKER_MODE="client",
                GH_BROKER_APP=app,
            ),
            capture_output=True,
        )
        assert b"ghs_" not in result.stdout + result.stderr
        if expected == "denied":
            assert result.returncode == 77 and b"no healthy primary" in result.stderr
        else:
            assert result.returncode == 0, result.stderr
            assert json.loads(result.stdout)[:2] == ["gh-" + expected, app]

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        list(pool.map(worker, ["michiru", "mare"]))


if __name__ == "__main__":
    pod(*sys.argv[1:])
