"""Release startup smoke test. Stop at the invalid gh path before socket or network use."""
import json
import runpy
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile
from unittest.mock import patch

binary, scratch = sys.argv[1:]
example = json.loads((Path(__file__).resolve().parents[1] / "deploy/broker.example.json").read_bytes())
example.update(gh="relative-path", repos="installation")
sentinel = b"synthetic-input"
frame = struct.pack(">H", len(sentinel)) + sentinel

with tempfile.TemporaryDirectory(dir=scratch) as directory:
    config = Path(directory) / "config"
    env = dict(GH_BROKER_CONFIG=str(config), PATH="/usr/bin:/bin")

    def deny(expected, *, settings=example, args=(), **io):
        config.write_text(json.dumps(settings))
        config.chmod(0o600)
        r = sp.run([binary, "broker", *args], env=env, timeout=8, capture_output=True, **io)
        assert r.returncode == 77 and not r.stdout
        assert r.stderr == b"gh-broker: " + expected + b"\n"

    unavailable = b"machine credential unavailable"
    deny(unavailable, stdin=sp.DEVNULL)
    with config.open("rb") as ordinary:
        deny(unavailable, stdin=ordinary)
    with sp.Popen([binary, "broker"], env=env, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE) as stalled:
        stalled.stdin.write(frame)
        stalled.stdin.flush()
        assert stalled.wait(timeout=8) == 77
        assert not stalled.stdout.read() and stalled.stderr.read() == b"gh-broker: " + unavailable + b"\n"
    for raw in (b"", frame[:-1], frame+b"\n", frame+frame, b"\x10\x01"+b"x"*4097):
        deny(unavailable, input=raw)
    for raw in (frame, b"\x10\x00"+b"x"*4096):
        deny(b"official binary requires absolute path", input=raw)
    for extra in (dict(access_group="unused"), dict(service_prefix="unused"),
                  dict(token_file="unused"), dict(signers=None),
                  dict(signers=[dict(alias="mare",provider="keychain")]),
                  dict(signers=[dict(alias="mare",provider="fixture")])):
        deny(b"invalid configuration", settings=dict(example, **extra), input=frame)
    missing = example.copy()
    del missing["signers"]
    deny(b"invalid configuration", settings=missing, input=frame)
    for action in ("check","add","remove","replace"):
        deny(b"expected broker or client git|gh ARGS...", args=["--machine-"+action], input=frame)
    print("PASS release requires bounded deployment pipe, no machine CLI, implicit signer or file input")

    launch = runpy.run_path(str(Path(__file__).resolve().parents[1]/"deploy/launch.py"))["launch"]
    # No token provider, network or listener. Check delivery up to the deliberate gh error.
    test_value = bytearray(sentinel)
    config.write_text(json.dumps(example))
    popen = sp.Popen

    def capture(args, **options):
        assert options["stdin"] == sp.PIPE and options["stdout"] == sp.DEVNULL
        assert options["close_fds"] and options["env"] == env
        assert args == [Path(binary).resolve(), "broker"]
        return popen(args, stderr=sp.PIPE, **options)

    with patch.object(sp, "Popen", capture):
        with launch(Path(binary).resolve(), config, test_value) as proc:
            assert proc.wait(timeout=8) == 77 and not any(test_value)
            assert proc.stderr.read() == b"gh-broker: official binary requires absolute path\n"
        invalid = bytearray(sentinel + b"\n")
        try:
            launch(Path(binary).resolve(), config, invalid)
        except ValueError:
            assert not any(invalid)
        else:
            raise AssertionError("invalid credential dispatched")
    print("PASS deployment adapter supplies a synthetic frame and clears caller buffer")
