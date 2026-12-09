#!/usr/bin/env python3
"""Realistic untrusted AI code-execution micro-workload.

Exercises Python interpreter startup, stdlib imports, short deterministic CPU
compute (hashing + linear algebra), and ephemeral scratch filesystem writes to
trigger copy-on-write page allocation inside the sandbox.
"""

import hashlib
import json
import os
import platform
import tempfile
import time


def main() -> None:
    t0 = time.monotonic_ns()

    # Deterministic compute: matrix-like dot products + SHA-256 chain
    acc = 0
    for i in range(1, 501):
        acc += (i * i) ^ (i << 3)

    digest = hashlib.sha256(f"micro-sandbox:{acc}".encode()).hexdigest()

    # CoW scratch write + readback verification inside ephemeral /tmp
    payload = (digest + "\n") * 256  # ~16 KiB dirty scratch file
    fd, path = tempfile.mkstemp(prefix="sbx_work_", dir="/tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
        with open(path, "r", encoding="utf-8") as f:
            read_len = len(f.read())
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass

    elapsed_us = (time.monotonic_ns() - t0) / 1000.0
    result = {
        "ok": True,
        "pid": os.getpid(),
        "kernel": platform.release(),
        "hostname": platform.node(),
        "checksum": digest[:16],
        "bytes_written": read_len,
        "in_guest_us": round(elapsed_us, 2),
    }
    print(json.dumps(result))


if __name__ == "__main__":
    main()
