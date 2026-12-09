# Engineering Decision Matrix & Systems War Stories

This note captures the real kernel and runtime bugs encountered while building and running `micro-sandbox-bench` across 1,000+ concurrent invocations, along with concrete production guidance for selecting a micro-sandbox architecture.

---

## 1. Production Runtime Selection Decision Matrix

| Requirement / Workload Profile | Recommended Runtime | Why |
|---|---|---|
| High-density bursty code execution, semi-trusted workloads, strict latency budget (<25 ms single-shot) | **`bwrap-seccomp` (+ `overlayfs` CoW) + cgroup v2 (`CLONE_INTO_CGROUP`)** | ~10 MiB PSS, near-native VFS speed on heavy Python imports (+8.5% on `numpy`+`scipy`), 12/12 isolation with compiled cBPF seccomp, and atomic fork/OOM containment via `clone3(CLONE_INTO_CGROUP)`. Shares host kernel (not suitable if hostile kernel 0-days are in threat model). |
| Untrusted multi-tenant LLM code execution on non-KVM hosts (standard cloud VMs / Kubernetes pods) | **`gVisor` (`systrap` + `overlay2` + checkpoint/restore)** | User-space Go kernel (`Sentry`) intercepts host kernel attack surface (12/12 isolation by default, emulated `dmesg`, blocked `keyctl`/`io_uring`), **74.5% RSS→PSS deduplication** at `c=16` (`24.1 MiB` PSS). Expect a ~3.7x metadata tax on C-extension import storms (`numpy`/`scipy`) unless pre-warmed via snapshots (`-19.3%` p50). |
| Hostile multi-tenant code execution on bare metal / nested-KVM with strongest isolation boundary | **`Firecracker` + `FICLONE`/`dm-thin` CoW + Record-and-Prefetch `userfaultfd`** | Hardware KVM virtualization eliminates shared-kernel exploit classes entirely; record-and-prefetch UFFD (`MADV_WILLNEED` over faulted offsets) cuts snapshot restore working set from 128+ MiB RAM to ~8–14 MiB hot pages. |

---

## 2. Real Systems War Stories Encountered During Benchmarking

### War Story 1: Unprivileged `bwrap` Leaked 431 Bytes of Host `dmesg`
- **Symptom**: Running our 12-vector active escape suite (`workloads/escape_probes.py`) showed `bwrap` passing 11/12 checks while `klogctl(SYSLOG_ACTION_READ_ALL)` returned 431 bytes of the real host kernel ring buffer (`EXT4-fs (vdc): mounted filesystem...`), and `keyctl()` returned `0` (not blocked).
- **Root Cause**: Linux user/mount/net/PID namespaces do **not** restrict non-namespaced syscalls like `syslog(2)` when `kernel.dmesg_restrict=0`. By contrast, gVisor Sentry intercepted `syslog(2)` and returned its synthetic boot ring buffer (`"Starting gVisor..."`) with zero host bytes.
- **Fix & Measured Delta**: Implemented a zero-dependency Go Linux cBPF assembler (`pkg/seccomp/bpf.go`) with an `AUDIT_ARCH_X86_64` guard (preventing 32-bit/x32 syscall confusion) and a 27-syscall deny-list (`syslog`, `keyctl`, `io_uring_*`, `bpf`, `userfaultfd`, `ptrace`, `mount`, `unshare`, etc.) streamed to `bwrap --seccomp 3`. Score jumped **11/12 → 12/12 (100%)** with statistically negligible latency overhead (`196.1 ms` vs `198.8 ms` p50 over 1,000 parallel runs at `c=16`).

### War Story 2: Classic Post-`Start()` Cgroup v2 TOCTOU Race Escaped Fork & OOM Bombs
- **Symptom**: On the first run of `sandbox-bench dos`, both the 80-child fork bomb (`pids.max=32`) and 256 MiB OOM bomb (`memory.max=64M`) **escaped** (`forked=80 rejected=0`, `SURVIVED`).
- **Root Cause**: Calling `cmd.Start()` followed by `leaf.AddPID(cmd.Process.Pid)` loses a microsecond race: `bwrap` immediately calls `clone()` with `CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWCGROUP`, spawning the child Python process in the *parent* cgroup before the Go harness writes `bwrap`'s PID to `cgroup.procs`.
- **Fix & Measured Delta**: Switched to Linux 5.7+ **`clone3(CLONE_INTO_CGROUP)`** via Go's `syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cgFD.Fd())}` (`pkg/isolation/dos.go`). Every child now starts atomically inside its cgroup leaf before instruction 0:
  - Fork bomb: **CONTAINED** (`pids.max=32` hit 51 times; 51 forks rejected).
  - OOM bomb: **CONTAINED** (kernel OOM-killed at exact `64.0 MiB` peak, `oom_kills=1, rc=137`).
  - Noisy neighbor: Uncapped neighbor inflated clean-tenant p99 by **1.46x** (`128.3 ms → 187.7 ms`); `CLONE_INTO_CGROUP` containment (`0.5 vCPU + 64 MiB`) reduced p99 inflation to **0.98x** (`126.1 ms`).

### War Story 3: Silent `runsc delete -f` Daemon Leak & Stdio Pipe Deadlocks
- **Symptom**: During the initial 1,000-run `gvisor-snapshot` sweep, run ~788 stalled and `ps` revealed ~2,400 orphaned `runsc-sandbox`, `runsc-gofer`, and `runsc-fd-parking` daemons.
- **Root Cause**: Two separate OCI runtime gotchas:
  1. `runsc create` and `runsc restore --detach` spawn background Sentry/Gofer daemons that inherit parent stdout/stderr pipes, deadlocking Go's `exec.Command.CombinedOutput()` on EOF unless stdio is backed by regular files and `Setsid: true` detaches the controlling TTY.
  2. Go's `flag` parser in `runsc delete` accepts `--force` / `-force`, **not** `-f`; passing `-f` silently failed teardown on every iteration while leaking 3 processes per run.
- **Fix**: Switched to `--force` + file-backed stdio + explicit `MNT_DETACH` cleanup of `null-netns`, verified `0` leaked processes after 1,000/1,000 runs.

### War Story 4: Cgroup v2 Root Controller Activation Overhead on `CLONE_NEWCGROUP`
- **Observation**: Enabling `+memory +pids +cpu` on `/sys/fs/cgroup/cgroup.subtree_control` added measurable kernel fork/teardown overhead to `bwrap --unshare-all` under 16-way parallel bursts (due to per-process accounting across all three controllers and `CLONE_NEWCGROUP`). Lesson: always run A/B comparisons back-to-back under identical kernel cgroup state rather than comparing across sessions.
