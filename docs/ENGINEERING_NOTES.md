# Engineering Decision Matrix & Systems War Stories

This note captures the real kernel and runtime bugs encountered while building and running `micro-sandbox-bench` across 1,000+ concurrent invocations, along with concrete production guidance for selecting a micro-sandbox architecture.

---

## 1. Production Runtime Selection Decision Matrix

| Requirement / Workload Profile | Recommended Runtime | Why |
|---|---|---|
| High-density bursty code execution, semi-trusted workloads, strict latency budget (<25 ms single-shot) | **`bwrap-seccomp` (+ `overlayfs` CoW) + cgroup v2 (`CLONE_INTO_CGROUP`)** | ~10 MiB PSS, near-native VFS speed on heavy Python imports (+8.5% on `numpy`+`scipy`), 12/12 isolation with compiled cBPF seccomp, and atomic fork/OOM containment via `clone3(CLONE_INTO_CGROUP)`. Shares host kernel (not suitable if hostile kernel 0-days are in threat model). |
| Untrusted multi-tenant LLM code execution on non-KVM hosts (standard cloud VMs / Kubernetes pods) | **`gVisor` (`gvisor-warm-pool` single-use pool, or `systrap` + `overlay2`)** | User-space Go kernel (`Sentry`) intercepts host kernel attack surface (**12/12 isolation**, emulated `dmesg`, blocked `keyctl`/`io_uring`). Pre-warming a single-use container pool over a read-only host UDS (`--host-uds=open`, `--network=none`) cuts p50 **12.6x** (`192.1 ms → 15.3 ms` — faster than unsandboxed cold `native`!) and slashes host minor page faults **69x** (`6,839 → 99`) and context switches **25x** (`6,394 → 248`), with zero state reuse across runs. |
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

### War Story 5: Why Async CoW Mount Pooling Backfired Under Saturation (Linux VFS `namespace_sem` Contention)
- **Hypothesis**: Moving `overlayfs` `mount(2)` and `umount2(2)`/`rm -rf` off the request thread into a background `OverlayPool` (`pkg/cow/pool.go`, `bwrap-seccomp-cow-pool`) should cut `bwrap-seccomp-cow` p99 latency.
- **Measured Reality (`c=16`, `n=1,000` back-to-back)**:
  - `prepare_cow_ns` p99 dropped **>11,000x** (`22.75 ms → 0.002 ms`).
  - `teardown_ns` p99 dropped **>10,000x** (`31.15 ms → 0.003 ms`).
  - Yet end-to-end `total_ns` p99 **regressed by +9.3%** (`477.5 ms → 524.5 ms`) because `exec_ns` p99 absorbed **+61.4 ms** (`462.1 ms → 523.5 ms`)! Even on a non-CPU-saturated `noop` workload at `c=4`, `exec_ns` rose `+4.5 ms`.
- **Root Cause**: Linux's VFS `namespace_sem` rwsem is a **global kernel lock** acquired exclusively (`down_write`) by `mount(2)` and `umount2(2)`. Because `bwrap` itself executes ~15 `mount`/`pivot_root`/`umount2` calls during every sandbox boot, running background `OverlayPool` refill + reaper goroutines in parallel doubles concurrent writers on `namespace_sem` — merely shifting the lock wait from `prepare_cow_ns` into `exec_ns`.
- **Takeaway**: Async mount pooling improves tail latency **only** when refill/GC is decoupled in time (deep pre-warmed burst pools with idle-time deferred reaping) or when CoW is moved off `namespace_sem` entirely (`FICLONE` reflinks, `dm-thin`, or Firecracker block snapshots).

### War Story 6: Single-Use Warm gVisor Pool Sizing (Little's Law) & `smaps_rollup` Polling Trap
- **Discovery 1 (`smaps_rollup` on 4 GiB Sentry VMA)**: Polling `/proc/<pid>/smaps_rollup` every 2 ms during a ~5 ms warm gVisor request added up to `23 ms` of observer overhead because Sentry maps a multi-GiB virtual address arena. Switching to a single-shot `ReadProcessTreeMemory` snapshot right before closing the single-use UDS connection cut observer overhead to ~1 ms while still capturing exact Sentry+Gofer+Python PSS (`25.3 MiB`) and host-kernel counter deltas (`99` minor faults, `248` context switches).
- **Discovery 2 (Little's Law Pool Exhaustion)**: On a 4-vCPU host, cold-booting a replacement `runsc` container takes ~180–200 ms of CPU, setting a physical background replenishment ceiling of ~18–20 sandboxes/sec. Within a pre-warmed burst (`c=4, n=28`, 32-slot pool), `gvisor-warm-pool` delivers **15.34 ms p50 / 44.52 ms p99** (beating cold unsandboxed `native` at `26.75 ms`!). Under unpaced sustained overload (`c=8, n=80`), once the 32-slot pool drains past replenishment capacity, p50 rises to `260.0 ms` (replenishment-bound). Production sizing equation: `PoolSize >= PeakBurstRPS * T_cold_boot` and `RefillCores >= SustainedRPS * CPU_cost_per_boot`.

### War Story 7: Host-Kernel Counter Accuracy vs. `wait4` `rusage` & Guest `getrusage`
- **Pitfall**: Calling `wait4(2)` on `bwrap` returns only `bwrap`'s tiny C binary `minflt` (`106`), omitting the grandchild `python3` process (`~1,830` faults); meanwhile inside gVisor Sentry, emulated `getrusage(RUSAGE_SELF)` stubs `ru_minflt` and `ru_nvcsw` to `0`.
- **Fix**: `pkg/metrics/memory.go` traverses `/proc/<pid>/task/*/children`, summing host-kernel `/proc/<pid>/stat` (`minflt + cminflt`) and `/proc/<pid>/task/*/status` (`voluntary_ctxt_switches`, `nonvoluntary_ctxt_switches`) across the full process tree (`bwrap + python3` and `runsc + Sentry + Gofer`), revealing the true 69x page-fault and 25x context-switch reduction of `gvisor-warm-pool`.
