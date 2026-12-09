#!/usr/bin/env python3
"""Metadata-heavy AI/scientific code-execution workload (import storm + SVD).

Importing numpy + scipy.linalg triggers hundreds of openat/newfstatat filesystem
metadata syscalls and shared-object mmaps, directly exposing user-space VFS /
Gofer IPC overhead (gVisor) versus host VFS (bubblewrap / native).
"""

import hashlib
import json
import os
import tempfile
import time


def main() -> None:
    t0 = time.monotonic_ns()
    import numpy as np
    import scipy.linalg as la

    t_import_ms = (time.monotonic_ns() - t0) / 1e6

    rng = np.random.default_rng(42)
    mat = rng.standard_normal((128, 128))
    sv = la.svdvals(mat)
    sig = hashlib.sha256(sv.tobytes()).hexdigest()[:16]

    # Trigger CoW scratch write
    fd, path = tempfile.mkstemp(prefix="sbx_storm_", dir="/tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(sv.tobytes())
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass

    total_ms = (time.monotonic_ns() - t0) / 1e6
    print(
        json.dumps(
            {
                "ok": True,
                "import_ms": round(t_import_ms, 2),
                "total_guest_ms": round(total_ms, 2),
                "top_sv": round(float(sv[0]), 4),
                "sig": sig,
            }
        )
    )


if __name__ == "__main__":
    main()
