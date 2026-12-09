# Architecture & Measurement Methodology

`micro-sandbox-bench` evaluates micro-sandbox isolation layers along three orthogonal axes:
1. **Cold-start & snapshot-restore latency** (`p50`, `p95`, `p99`, `p99.9`, and tail amplification under concurrency contention).
2. **Per-sandbox memory overhead & pack density** (`RSS`, `PSS`, `Private_Dirty`, and CoW page-sharing ratios).
3. **Adversarial containment guarantees** (12 active escape probes verified against live host canaries).

---

## 1. System Architecture

```
┌────────────────────────────────────────────────────────────────────────────┐
│  Go High-Concurrency Orchestrator (cmd/sandbox-bench, pkg/harness)         │
│  • Goroutine worker pool (c = 1..32+, N = 1,000+ parallel runs, no GIL)    │
│  • CLOCK_MONOTONIC nanosecond phase spans (prepare_cow / spawn / exec / td)│
│  • /proc/<pid>/smaps_rollup process-tree sampler + cgroup v2 memory.peak   │
│  • Streaming JSONL writer + Chrome Trace Event (Perfetto) exporter         │
└───────────────────────────────┬────────────────────────────────────────────┘
                                │ Driver Interface (pkg/sandbox)
     ┌──────────────────────────┼──────────────────────────┬─────────────────┐
     ▼                          ▼                          ▼                 ▼
┌──────────────┐      ┌──────────────────┐      ┌──────────────────┐  ┌──────────────────┐
│ native       │      │ bwrap / bwrap-cow│      │ gvisor-systrap   │  │ firecracker-cold │
│ host execve  │      │ Linux namespaces │      │ gvisor-snapshot  │  │ firecracker-snap │
│ (baseline)   │      │ + cap-drop ALL   │      │ Sentry + Gofer   │  │ KVM microVM +    │
│              │      │ + overlayfs CoW  │      │ + overlay2 CoW   │  │ UFFD / FICLONE   │
└──────────────┘      └──────────────────┘      └──────────────────┘  └──────────────────┘
                                │
                                ▼
┌────────────────────────────────────────────────────────────────────────────┐
│  Python Analysis, Visualization & Reporting Pipeline (analysis/)           │
│  • Non-parametric 95% bootstrap CIs for p50/p99 (analyze.py)               │
│  • Empirical CDF, phase waterfall, scaling curves, PSS/RSS, strace (charts)│
│  • Automated BENCHMARK_REPORT.md & BOTTLENECK_TRACES.md builder (report.py)│
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Isolation Tiers & Threat Model

| Runtime | Kernel Boundary | Filesystem CoW Strategy | Network Isolation | Memory Deduplication |
|---|---|---|---|---|
| `native` | None (host Linux kernel) | Host FS | Host netns (none) | OS page cache |
| `bwrap` | Linux namespaces (`user`, `pid`, `ipc`, `net`, `uts`, `mnt`) + `--cap-drop ALL` | Read-only bind mounts + ephemeral `tmpfs` | Isolated `CLONE_NEWNET` (loopback only) | Shared host page cache |
| `bwrap-cow` | Same as `bwrap` | Per-run kernel `overlayfs` (`lowerdir` RO + ephemeral `upperdir`) | Isolated `CLONE_NEWNET` | Shared `lowerdir` page cache |
| `gvisor-systrap` | User-space kernel (`Sentry`) intercepting guest syscalls via `systrap` + `Gofer` FS proxy | `--overlay2=all:self` CoW writable layer over RO binds | `--network=none` (Sentry netstack) | Shared Sentry/Gofer text pages |
| `gvisor-snapshot` | Same as `gvisor-systrap` | Checkpoint/restore (`pages.img` + `checkpoint.img`) + `overlay2` CoW | `--network=none` | Shared read-only checkpoint pages |
| `firecracker-cold` | Hardware KVM VM boundary (`vCPU` + minimal Rust VMM + VirtIO) | `FICLONE` reflink (XFS/Btrfs) or sparse ext4 rootfs clone | No host NIC; AF_VSOCK control plane only | Host page cache on backing image |
| `firecracker-snapshot` | Hardware KVM VM boundary | `snapshot/load` (`enable_diff_snapshots`) + `userfaultfd` lazy demand paging | AF_VSOCK control plane only | `MAP_SHARED` read-only snapshot `mem_file` served on fault via `UFFDIO_COPY` |

---

## 3. Copy-on-Write (CoW) & Snapshot Internals

### Kernel `overlayfs` (`pkg/cow/manager.go`)
Each `bwrap-cow` invocation mounts an ephemeral overlay (`lowerdir=<immutable-base>,upperdir=<run-upper>,workdir=<run-work>`) directly via `syscall.Mount("overlay", ...)` when running privileged (avoiding `sudo` PAM fork overhead) and detaches via `syscall.Unmount(..., MNT_DETACH)`. Dirty bytes written by untrusted code are measured directly from `upperdir` before teardown.

### gVisor Checkpoint/Restore (`pkg/sandbox/gvisor.go`)
`Prepare()` starts a warm base Python OCI container under `runsc --platform=systrap --overlay2=all:self`, executes `runsc checkpoint --image-path <dir>` to snapshot Sentry state and memory pages (`checkpoint.img`, `pages.img`, `pages_meta.img`), and tears down the template container. Each benchmark iteration invokes `runsc restore --detach` against the immutable OCI bundle, executes the workload via `runsc exec`, and deletes the container.

### Firecracker CoW Rootfs & `userfaultfd` Lazy Paging (`pkg/sandbox/firecracker_uffd.go`)
Rather than eagerly copying a 128+ MiB guest memory file into RAM before vCPU resume, `UFFDPager` `mmap`s `mem.snap` once with `PROT_READ | MAP_SHARED` and listens on a Unix domain socket. On `PUT /snapshot/load` with `mem_backend.backend_type = "Uffd"`, Firecracker passes the `UFFD` file descriptor over `SCM_RIGHTS` alongside JSON `UFFDMemoryRegion` descriptors. The pager translates each faulting guest virtual address to its snapshot file offset and resolves faults on demand via `ioctl(uffd, UFFDIO_COPY, ...)`, recording exact fault counts and active working-set MiB.

---

## 4. Measurement Methodology & Avoiding Common Pitfalls

1. **Monotonic Phase Spans**: Every run records four non-overlapping `time.Now()` (`CLOCK_MONOTONIC`) durations: `prepare_cow_ns`, `spawn_ns`, `exec_ns`, and `teardown_ns`, plus `start_offset_ns` relative to benchmark epoch so worker lanes reconstruct cleanly in Perfetto UI.
2. **RSS vs. PSS Memory Accounting**: Multi-tenant sandbox density cannot be estimated from `RSS` (`rusage.Maxrss`) alone because `RSS` counts shared read-only mappings (e.g., `libpython3.12.so`, `libc`, and `runsc` binary text) once per sandbox. `pkg/metrics/memory.go` traverses `/proc/<pid>/task/*/children` across the entire runtime process tree and sums `/proc/<pid>/smaps_rollup` (`Rss`, `Pss`, `Private_Dirty`, `Shared_Clean`).
3. **Process Group & File-Backed Stdio Hygiene**: OCI runtimes like `runsc create`/`restore` spawn detached Sentry and Gofer daemons that inherit parent stdio file descriptors and controlling TTYs. Running with `SysProcAttr{Setsid: true}` and file-backed stdio prevents pipe-EOF deadlocks and terminal signal leaks under 1,000-run concurrency.
4. **Statistical Rigor**: Warmup iterations are discarded prior to timing. Non-parametric 95% bootstrap confidence intervals (400 resamples) are computed for `p50` and `p99` in `analysis/analyze.py`.
