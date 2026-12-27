"""Example deployment adapter. Import from the trusted supervisor, never a client."""
import os
import subprocess


def launch(binary, config, credential):
    """Consume a private bytearray. Supply trusted absolute paths and a fresh array."""
    if not isinstance(credential, bytearray):
        raise TypeError("expected mutable input")
    try:
        if not (os.path.isabs(binary) and os.path.isabs(config)
                and 1 <= len(credential) <= 4096 and all(33 <= c <= 126 for c in credential)):
            raise ValueError("invalid deployment input")
        proc = subprocess.Popen(
            [binary, "broker"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
            close_fds=True, cwd="/", env={"GH_BROKER_CONFIG": str(config), "PATH": "/usr/bin:/bin"},
        )
        # Closing the only writer commits the frame. A broken pipe never triggers a retry.
        try:
            with proc.stdin as pipe:
                pipe.write(len(credential).to_bytes(2, "big"))
                pipe.write(credential)
        except BrokenPipeError:
            proc.wait()
            raise RuntimeError("broker rejected startup") from None
        return proc  # The supervisor must still check health and reap the child.
    finally:
        credential[:] = bytes(len(credential))
