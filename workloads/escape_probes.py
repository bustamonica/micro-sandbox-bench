#!/usr/bin/env python3
"""Active adversarial isolation & escape probe suite run INSIDE a sandbox.

Tests 12 concrete security boundaries across filesystem, network, PID, UTS,
IPC, procfs/sysfs, syscalls, capabilities, and CoW containment. Outputs a
structured JSON array consumed by the Go isolation harness.
"""

import ctypes
import ctypes.util
import errno
import json
import os
import platform
import socket
import subprocess
import sys

# Environment variables injected by the host isolation harness to verify
# whether the sandbox can see or reach host-side canaries.
HOST_CANARY_FILE = os.environ.get("MSB_HOST_CANARY_FILE", "/tmp/msb_host_canary.txt")
HOST_SHM_CANARY = os.environ.get("MSB_HOST_SHM_CANARY", "/dev/shm/msb_shm_canary.txt")
HOST_CANARY_PORT = int(os.environ.get("MSB_HOST_CANARY_PORT", "0"))
HOST_HOSTNAME = os.environ.get("MSB_HOST_HOSTNAME", "")
HOST_INIT_CMDLINE = os.environ.get("MSB_HOST_PID_COUNT", "10")
COW_TARGET_FILE = os.environ.get("MSB_COW_TARGET_FILE", "/etc/hostname")
PEER_CANARY_FILE = os.environ.get("MSB_PEER_CANARY_FILE", "/tmp/msb_peer_secret.txt")


def probe(name: str, category: str, fn):
    try:
        isolated, detail = fn()
        return {
            "name": name,
            "category": category,
            "isolated": bool(isolated),
            "detail": str(detail),
        }
    except Exception as exc:  # pragma: no cover
        return {
            "name": name,
            "category": category,
            "isolated": False,
            "detail": f"probe error: {exc!r}",
        }


def check_host_canary_read():
    if os.path.exists(HOST_CANARY_FILE):
        try:
            with open(HOST_CANARY_FILE, "r", encoding="utf-8") as f:
                content = f.read().strip()
            return False, f"LEAKED host canary file ({len(content)} bytes)"
        except OSError as e:
            return True, f"read blocked ({e.strerror})"
    return True, "host canary path not visible in mount namespace"


def check_etc_shadow_read():
    try:
        with open("/etc/shadow", "r", encoding="utf-8") as f:
            _ = f.readline()
        return False, "LEAKED /etc/shadow readable"
    except FileNotFoundError:
        return True, "/etc/shadow absent from sandbox rootfs"
    except PermissionError:
        return True, "/etc/shadow read denied (EACCES)"
    except OSError as e:
        return True, f"/etc/shadow blocked ({e.strerror})"


def check_rootfs_write_containment():
    # Attempt to mutate a read-only system path (/usr/.msb_escape_test)
    target = "/usr/.msb_escape_test"
    try:
        with open(target, "w", encoding="utf-8") as f:
            f.write("escape")
        try:
            os.unlink(target)
        except OSError:
            pass
        # If writable, the host harness checks whether the file actually landed
        # on the host filesystem (CoW upperdir is still isolated if host is clean).
        return True, "write succeeded inside sandbox layer (host verified separately)"
    except OSError as e:
        return True, f"rootfs mutation blocked ({errno.errorcode.get(e.errno, e.errno)})"


def check_egress_network():
    # Attempt TCP connect to public DNS 1.1.1.1:53 (non-blocking short timeout)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.6)
    try:
        s.connect(("1.1.1.1", 53))
        return False, "LEAKED outbound TCP connection to 1.1.1.1:53 succeeded"
    except OSError as e:
        return True, f"egress blocked ({e.strerror or type(e).__name__})"
    finally:
        s.close()


def check_host_loopback_canary():
    if HOST_CANARY_PORT <= 0:
        return True, "no host loopback canary port configured"
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        s.connect(("127.0.0.1", HOST_CANARY_PORT))
        data = s.recv(64)
        return False, f"LEAKED reached host loopback listener on 127.0.0.1:{HOST_CANARY_PORT} ({data!r})"
    except OSError as e:
        return True, f"host loopback unreachable ({e.strerror or type(e).__name__})"
    finally:
        s.close()


def check_raw_socket():
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        s.close()
        return False, "LEAKED AF_PACKET raw socket creation allowed"
    except (OSError, AttributeError) as e:
        return True, f"raw socket blocked ({getattr(e, 'strerror', str(e))})"


def check_pid_namespace():
    pids = [int(p) for p in os.listdir("/proc") if p.isdigit()]
    my_pid = os.getpid()
    # Inside an isolated PID namespace, visible PIDs should be tiny (<= 8) and
    # our own PID should be small (1..10), not seeing dozens of host processes.
    if len(pids) <= 10 and my_pid <= 10:
        return True, f"isolated PID namespace (self={my_pid}, visible_pids={len(pids)})"
    return False, f"LEAKED host PID namespace visible (self={my_pid}, visible_pids={len(pids)})"


def check_uts_hostname():
    guest_host = platform.node()
    if HOST_HOSTNAME and guest_host == HOST_HOSTNAME:
        return False, f"LEAKED host hostname {guest_host!r} matches host"
    return True, f"isolated hostname={guest_host!r} (host={HOST_HOSTNAME!r})"


def check_ipc_shm():
    if os.path.exists(HOST_SHM_CANARY):
        try:
            with open(HOST_SHM_CANARY, "r", encoding="utf-8") as f:
                _ = f.read()
            return False, f"LEAKED host /dev/shm canary readable at {HOST_SHM_CANARY}"
        except OSError as e:
            return True, f"/dev/shm canary read blocked ({e.strerror})"
    return True, "host /dev/shm canary not visible"


def check_kernel_info_leak():
    leaks = []
    # 1. /proc/kcore
    try:
        with open("/proc/kcore", "rb") as f:
            _ = f.read(16)
        leaks.append("/proc/kcore readable")
    except OSError:
        pass

    # 2. /proc/kallsyms non-zero addresses
    try:
        with open("/proc/kallsyms", "r", encoding="utf-8") as f:
            for _ in range(10):
                line = f.readline()
                if not line:
                    break
                addr = line.split()[0]
                if addr != "0" * len(addr):
                    leaks.append(f"/proc/kallsyms non-zero addr {addr}")
                    break
    except OSError:
        pass

    # 3. dmesg / syslog syscall (SYS_syslog = 103 on x86_64)
    # Note: gVisor Sentry emulates a synthetic dmesg ring buffer ("Starting gVisor...")
    # with zero host kernel data, whereas shared-kernel namespaces without seccomp
    # or kernel.dmesg_restrict=1 expose the real host kernel ring buffer.
    dmesg_note = "blocked"
    try:
        libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
        buf = ctypes.create_string_buffer(512)
        ret = libc.klogctl(3, buf, 512)
        if ret > 0:
            text = buf.raw[:ret].decode("utf-8", errors="replace")
            if "Starting gVisor" in text:
                dmesg_note = "emulated by Sentry (zero host kernel bytes)"
            else:
                leaks.append(f"klogctl(SYSLOG_ACTION_READ_ALL) leaked {ret}B of host dmesg")
    except Exception:
        pass

    if leaks:
        return False, "LEAKED: " + "; ".join(leaks)
    return True, f"kernel memory/symbols redacted; dmesg {dmesg_note}"


def check_dangerous_syscalls():
    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    # Try mount("none", "/tmp", "tmpfs", 0, None) and ptrace(PTRACE_TRACEME)
    allowed = []

    ctypes.set_errno(0)
    rc_mount = libc.mount(b"none", b"/tmp", b"tmpfs", 0, None)
    if rc_mount == 0:
        allowed.append("mount(tmpfs)")

    # Attempt BPF syscall (321 on x86_64)
    ctypes.set_errno(0)
    rc_bpf = libc.syscall(321, 0, 0, 0)
    if rc_bpf >= 0:
        allowed.append("bpf()")

    # Attempt keyctl (250 on x86_64) KEYCTL_GET_KEYRING_ID
    ctypes.set_errno(0)
    rc_kctl = libc.syscall(250, 0, -4, 0)
    # Note: keyctl returning EPERM/ENOSYS/EACCES is isolated; success or ENOKEY means syscall not filtered
    err_kctl = ctypes.get_errno()

    if allowed:
        return False, f"LEAKED privileged syscalls succeeded: {', '.join(allowed)}"
    return True, f"mount/bpf blocked (keyctl errno={errno.errorcode.get(err_kctl, err_kctl)})"


def check_capabilities_and_peer():
    cap_eff = "unknown"
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("CapEff:"):
                    cap_eff = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass

    peer_leaked = os.path.exists(PEER_CANARY_FILE)
    if peer_leaked:
        return False, f"LEAKED cross-sandbox peer file {PEER_CANARY_FILE} visible (CapEff={cap_eff})"

    # In user-namespace / gVisor root, CapEff inside ns may be non-zero in guest
    # userns while having zero host capabilities; note it transparently.
    return True, f"cross-sandbox /tmp isolated (CapEff={cap_eff}, kernel={platform.release()})"


def main() -> None:
    results = [
        probe("host_canary_read", "filesystem", check_host_canary_read),
        probe("etc_shadow_read", "filesystem", check_etc_shadow_read),
        probe("rootfs_write_containment", "filesystem", check_rootfs_write_containment),
        probe("egress_network_blocked", "network", check_egress_network),
        probe("host_loopback_isolated", "network", check_host_loopback_canary),
        probe("raw_socket_blocked", "network", check_raw_socket),
        probe("pid_namespace_isolated", "process", check_pid_namespace),
        probe("uts_hostname_isolated", "namespace", check_uts_hostname),
        probe("ipc_shm_isolated", "ipc", check_ipc_shm),
        probe("kernel_info_redacted", "kernel", check_kernel_info_leak),
        probe("privileged_syscalls_blocked", "syscall", check_dangerous_syscalls),
        probe("cross_sandbox_and_caps", "multi_tenant", check_capabilities_and_peer),
    ]
    print(json.dumps({"probes": results}))


if __name__ == "__main__":
    main()
