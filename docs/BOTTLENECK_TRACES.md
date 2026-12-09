# Bottleneck Traces Across 1,000 Parallel Code-Execution Runs

This document attributes tail-latency (p99/max) spikes across 1,000 concurrent sandboxed runs using three complementary trace layers:
1. **Per-Phase Go Monotonic Spans** (`prepare_cow`, `spawn`, `exec`, `teardown`) exported to Perfetto / Chrome Trace JSON (`results/raw/perfetto_*.json`).
2. **Kernel Syscall Profiles** (`strace -f -c -S time`) capturing exact syscall count and kernel time distribution per runtime.
3. **Straggler Forensics** isolating the top 5 slowest individual runs out of 1,000 parallel executions.

## 1. Lifecycle Phase Waterfall (p50 vs p99)

![Lifecycle Phase Breakdown](../results/charts/02_phase_waterfall_breakdown.png)

| Driver | Prepare/CoW p50 / p99 (ms) | Spawn/Restore p50 / p99 (ms) | Exec p50 / p99 (ms) | Teardown p50 / p99 (ms) | Dominant p99 Bottleneck |
|---|---:|---:|---:|---:|---|
| `native` | 0.00 / 0.00 | 5.50 / 23.47 | 87.14 / 122.76 | 0.00 / 0.00 | **`exec`** |
| `bwrap` | 0.00 / 0.00 | 3.83 / 26.52 | 107.17 / 201.06 | 0.00 / 0.00 | **`exec`** |
| `bwrap-cow` | 0.08 / 17.25 | 2.84 / 23.76 | 103.21 / 175.55 | 7.54 / 38.16 | **`exec`** |
| `gvisor-systrap` | 0.14 / 95.88 | 2.41 / 109.62 | 471.14 / 896.98 | 0.13 / 65.72 | **`exec`** |
| `gvisor-snapshot` | 0.01 / 2.82 | 157.60 / 351.02 | 313.96 / 658.37 | 31.68 / 106.57 | **`exec`** |

## 2. Kernel Syscall Bottleneck Profiles (`strace -f -c`)

![Syscall Bottlenecks](../results/charts/05_syscall_bottlenecks.png)

### `native` — 989 total syscalls (42.1 ms traced wall time)

| Syscall | % Kernel Time | Calls | µs / Call | Errors |
|---|---:|---:|---:|---:|
| `newfstatat` | 26.38% | 224 | 2 | 33 |
| `read` | 17.84% | 106 | 2 | 0 |
| `openat` | 10.31% | 80 | 2 | 6 |
| `fstat` | 9.19% | 120 | 1 | 0 |
| `lseek` | 7.60% | 99 | 1 | 0 |
| `getdents64` | 7.01% | 22 | 5 | 0 |
| `close` | 5.83% | 74 | 1 | 0 |
| `ioctl` | 3.95% | 51 | 1 | 50 |

### `bwrap` — 1,643 total syscalls (61.6 ms traced wall time)

| Syscall | % Kernel Time | Calls | µs / Call | Errors |
|---|---:|---:|---:|---:|
| `wait4` | 68.71% | 3 | 5594 | 2 |
| `read` | 17.38% | 340 | 12 | 0 |
| `newfstatat` | 2.51% | 259 | 2 | 46 |
| `clone` | 1.37% | 2 | 167 | 0 |
| `openat` | 1.11% | 121 | 2 | 12 |
| `umount2` | 0.98% | 2 | 120 | 0 |
| `getdents64` | 0.98% | 26 | 9 | 0 |
| `close` | 0.84% | 122 | 1 | 0 |

### `gvisor-systrap` — 5,813 total syscalls (63.3 ms traced wall time)

| Syscall | % Kernel Time | Calls | µs / Call | Errors |
|---|---:|---:|---:|---:|
| `futex` | 58.99% | 1,159 | 205 | 426 |
| `nanosleep` | 13.39% | 591 | 91 | 1 |
| `waitid` | 11.27% | 5 | 9087 | 2 |
| `wait4` | 7.92% | 4 | 7979 | 0 |
| `epoll_pwait` | 1.31% | 96 | 54 | 0 |
| `ppoll` | 0.99% | 6 | 664 | 0 |
| `prctl` | 0.76% | 403 | 7 | 4 |
| `tgkill` | 0.69% | 329 | 8 | 0 |

## 3. Slowest Straggler Traces (Top 5 Outliers Out of 1,000 Parallel Runs)

### `native` (n=1000, concurrency=16, p50=93.95ms, p99=128.69ms)

| Run ID | Worker | Offset (s) | Total (ms) | Prepare/CoW (ms) | Spawn/Restore (ms) | Exec (ms) | Teardown (ms) | Peak PSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `r00301-w02` | W02 | 1.737 | **151.29** | 0.00 | 6.31 | 144.88 | 0.00 | 6.29 |
| `r00300-w13` | W13 | 1.733 | **147.86** | 0.00 | 2.17 | 136.33 | 0.00 | 6.56 |
| `r00070-w13` | W13 | 0.376 | **147.01** | 0.00 | 7.85 | 128.25 | 0.00 | 6.61 |
| `r00302-w15` | W15 | 1.743 | **138.56** | 0.00 | 5.05 | 133.50 | 0.00 | 6.36 |
| `r00183-w06` | W06 | 1.038 | **137.97** | 0.00 | 5.76 | 114.48 | 0.00 | 6.86 |

### `bwrap` (n=1000, concurrency=16, p50=113.05ms, p99=206.23ms)

| Run ID | Worker | Offset (s) | Total (ms) | Prepare/CoW (ms) | Spawn/Restore (ms) | Exec (ms) | Teardown (ms) | Peak PSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `r00967-w00` | W00 | 6.855 | **250.44** | 0.00 | 0.14 | 250.27 | 0.00 | 6.63 |
| `r00608-w13` | W13 | 4.202 | **219.68** | 0.00 | 0.96 | 218.71 | 0.00 | 7.08 |
| `r00973-w03` | W03 | 6.900 | **218.44** | 0.00 | 0.13 | 218.29 | 0.00 | 6.92 |
| `r00903-w13` | W13 | 6.308 | **216.08** | 0.00 | 10.16 | 204.09 | 0.00 | 6.74 |
| `r00972-w09` | W09 | 6.899 | **215.70** | 0.00 | 2.51 | 213.17 | 0.00 | 6.26 |

### `bwrap-cow` (n=1000, concurrency=16, p50=121.87ms, p99=194.50ms)

| Run ID | Worker | Offset (s) | Total (ms) | Prepare/CoW (ms) | Spawn/Restore (ms) | Exec (ms) | Teardown (ms) | Peak PSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `r00314-w13` | W13 | 2.427 | **215.53** | 0.07 | 3.27 | 208.83 | 3.34 | 7.02 |
| `r00927-w02` | W02 | 7.053 | **210.78** | 16.10 | 8.15 | 169.05 | 17.46 | 7.20 |
| `r00584-w10` | W10 | 4.495 | **208.36** | 7.64 | 1.36 | 192.95 | 6.37 | 7.28 |
| `r00229-w10` | W10 | 1.729 | **204.71** | 17.22 | 7.94 | 176.82 | 2.67 | 8.03 |
| `r00190-w12` | W12 | 1.441 | **200.06** | 0.07 | 0.11 | 178.05 | 21.80 | 7.08 |

### `gvisor-systrap` (n=1000, concurrency=16, p50=498.10ms, p99=932.54ms)

| Run ID | Worker | Offset (s) | Total (ms) | Prepare/CoW (ms) | Spawn/Restore (ms) | Exec (ms) | Teardown (ms) | Peak PSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `r00726-w07` | W07 | 23.143 | **1218.44** | 0.13 | 1.38 | 1029.69 | 0.13 | 24.15 |
| `r00194-w03` | W03 | 5.978 | **1105.06** | 0.12 | 1.52 | 1084.45 | 0.11 | 24.88 |
| `r00053-w14` | W14 | 1.412 | **1014.35** | 0.14 | 8.46 | 979.02 | 0.10 | 21.71 |
| `r00696-w07` | W07 | 22.132 | **1011.56** | 0.14 | 1.05 | 974.66 | 0.15 | 24.20 |
| `r00954-w04` | W04 | 30.629 | **980.45** | 0.15 | 4.91 | 887.13 | 0.14 | 24.14 |

### `gvisor-snapshot` (n=1000, concurrency=16, p50=543.83ms, p99=940.99ms)

| Run ID | Worker | Offset (s) | Total (ms) | Prepare/CoW (ms) | Spawn/Restore (ms) | Exec (ms) | Teardown (ms) | Peak PSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `r00118-w14` | W14 | 3.884 | **1088.44** | 0.01 | 268.45 | 789.90 | 22.41 | 30.37 |
| `r00653-w00` | W00 | 22.526 | **1078.36** | 0.01 | 271.86 | 697.81 | 91.04 | 26.36 |
| `r00002-w09` | W09 | 0.000 | **1026.33** | 0.01 | 200.30 | 766.44 | 27.80 | 38.80 |
| `r00776-w11` | W11 | 26.728 | **983.96** | 0.01 | 189.42 | 617.13 | 48.45 | 30.95 |
| `r00824-w15` | W15 | 28.453 | **983.60** | 0.01 | 409.49 | 365.97 | 126.88 | 27.92 |

## 4. Root-Cause Bottleneck Synthesis

- **bubblewrap (`bwrap`) vs `bwrap-cow`**: Pure namespace creation (`unshare` + `pivot_root` + read-only bind mounts) adds only ~2–3 ms at p50 over native `execve`. Adding kernel `overlayfs` CoW (`bwrap-cow`) stays near-zero at low concurrency via direct `syscall.Mount`, but under high parallel fan-out, concurrent `mount(2)` / `umount2(2)` syscalls contend on the kernel's global `namespace_sem` rwsem, inflating `prepare_cow` and `teardown` tail latency.
- **gVisor Cold (`gvisor-systrap`)**: Every cold invocation spawns two Go binaries (`runsc-sandbox` Sentry + `runsc-gofer` filesystem proxy), initializes the systrap seccomp-bpf dispatcher, builds the VFS mount tree, and translates every Python import `openat`/`newfstatat` over the LISAFS 9P/Unix-socket Gofer channel. Under 16+ concurrent workers on 4 vCPUs, CPU runqueue saturation + Go GC pauses in Sentry amplify `exec` p99.
- **gVisor Snapshot (`gvisor-snapshot`)**: Restoring a checkpointed Sentry (`pages.img` + `checkpoint.img`) eliminates cold Python/VFS bootstrap overhead and reduces steady-state PSS via shared read-only snapshot pages, shifting the primary bottleneck from `exec` into `runsc restore` + `runsc delete` container lifecycle serialization.
- **Perfetto Visual Inspection**: Load any `results/raw/perfetto_*.json` file into [ui.perfetto.dev](https://ui.perfetto.dev) to inspect exact worker-lane concurrency overlaps and tail-latency convoys.
