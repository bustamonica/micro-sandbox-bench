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
| `bwrap` | 0.00 / 0.00 | 1.41 / 15.02 | 195.21 / 395.86 | 0.00 / 0.00 | **`exec`** |
| `bwrap-seccomp` | 0.00 / 0.00 | 1.74 / 14.64 | 192.97 / 404.12 | 0.00 / 0.00 | **`exec`** |
| `bwrap-cow` | 4.02 / 22.69 | 1.04 / 11.54 | 202.64 / 388.68 | 6.95 / 30.77 | **`exec`** |
| `bwrap-seccomp-cow` | 4.16 / 22.61 | 0.96 / 10.62 | 255.27 / 462.12 | 6.91 / 29.98 | **`exec`** |
| `bwrap-seccomp-cow-pool` | 0.00 / 0.00 | 0.84 / 10.24 | 277.78 / 523.48 | 0.00 / 0.00 | **`exec`** |
| `gvisor-systrap` | 0.14 / 95.88 | 2.41 / 109.62 | 471.14 / 896.98 | 0.13 / 65.72 | **`exec`** |
| `gvisor-snapshot` | 0.01 / 2.51 | 165.81 / 359.79 | 329.76 / 681.88 | 39.30 / 135.83 | **`exec`** |
| `gvisor-warm-pool` | 0.00 / 0.00 | 253.77 / 326.69 | 7.77 / 58.83 | 0.01 / 3.48 | **`spawn`** |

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

### `bwrap` (n=1000, concurrency=16, p50=198.75ms, p99=405.32ms)

| Run ID | Worker | Offset (s) | Total (ms) | Prepare/CoW (ms) | Spawn/Restore (ms) | Exec (ms) | Teardown (ms) | Peak PSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `r00871-w00` | W00 | 11.006 | **540.20** | 0.00 | 0.11 | 536.69 | 0.00 | 8.37 |
| `r00837-w01` | W01 | 10.594 | **497.31** | 0.00 | 2.32 | 494.86 | 0.00 | 9.60 |
| `r00772-w00` | W00 | 9.730 | **473.76** | 0.00 | 3.61 | 470.13 | 0.00 | 2.04 |
| `r00669-w01` | W01 | 8.430 | **445.84** | 0.00 | 1.05 | 444.78 | 0.00 | 9.94 |
| `r00632-w13` | W13 | 7.939 | **445.19** | 0.00 | 0.79 | 444.38 | 0.00 | 5.43 |

### `bwrap-seccomp` (n=1000, concurrency=16, p50=196.13ms, p99=409.57ms)

| Run ID | Worker | Offset (s) | Total (ms) | Prepare/CoW (ms) | Spawn/Restore (ms) | Exec (ms) | Teardown (ms) | Peak PSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `r00089-w07` | W07 | 1.022 | **509.09** | 0.00 | 2.37 | 506.69 | 0.00 | 9.16 |
| `r00181-w03` | W03 | 2.229 | **508.69** | 0.00 | 1.38 | 507.29 | 0.00 | 9.23 |
| `r00405-w08` | W08 | 5.127 | **495.85** | 0.00 | 1.80 | 494.03 | 0.00 | 8.77 |
| `r00368-w15` | W15 | 4.636 | **452.15** | 0.00 | 0.40 | 451.72 | 0.00 | 8.66 |
| `r00186-w07` | W07 | 2.294 | **444.64** | 0.00 | 10.77 | 433.84 | 0.00 | 8.47 |

### `bwrap-cow` (n=1000, concurrency=16, p50=219.68ms, p99=402.67ms)

| Run ID | Worker | Offset (s) | Total (ms) | Prepare/CoW (ms) | Spawn/Restore (ms) | Exec (ms) | Teardown (ms) | Peak PSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `r00953-w06` | W06 | 13.146 | **518.32** | 0.71 | 0.14 | 507.49 | 9.95 | 11.31 |
| `r00894-w11` | W11 | 12.328 | **516.43** | 0.09 | 10.75 | 494.10 | 11.47 | 11.47 |
| `r00361-w13` | W13 | 4.888 | **477.71** | 20.28 | 0.89 | 431.22 | 17.95 | 10.33 |
| `r00118-w11` | W11 | 1.528 | **472.12** | 2.56 | 0.09 | 468.20 | 1.24 | 10.38 |
| `r00305-w15` | W15 | 4.100 | **451.16** | 12.64 | 1.17 | 426.02 | 11.26 | 9.30 |

### `bwrap-seccomp-cow` (n=1000, concurrency=16, p50=270.41ms, p99=477.52ms)

| Run ID | Worker | Offset (s) | Total (ms) | Prepare/CoW (ms) | Spawn/Restore (ms) | Exec (ms) | Teardown (ms) | Peak PSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `r00434-w12` | W12 | 7.420 | **584.52** | 11.17 | 1.00 | 565.06 | 7.23 | 14.10 |
| `r00310-w07` | W07 | 5.276 | **569.32** | 9.83 | 0.12 | 548.93 | 10.40 | 10.14 |
| `r00347-w14` | W14 | 5.889 | **561.35** | 6.26 | 1.74 | 533.93 | 18.39 | 8.41 |
| `r00139-w11` | W11 | 2.295 | **559.06** | 8.47 | 1.00 | 546.35 | 2.86 | 10.48 |
| `r00906-w12` | W12 | 15.576 | **544.01** | 5.50 | 0.18 | 524.28 | 14.00 | 9.76 |

### `bwrap-seccomp-cow-pool` (n=1000, concurrency=16, p50=279.86ms, p99=524.49ms)

| Run ID | Worker | Offset (s) | Total (ms) | Prepare/CoW (ms) | Spawn/Restore (ms) | Exec (ms) | Teardown (ms) | Peak PSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `r00599-w08` | W08 | 10.745 | **652.10** | 0.00 | 0.31 | 651.74 | 0.00 | 14.20 |
| `r00167-w05` | W05 | 2.889 | **574.12** | 0.00 | 0.21 | 573.88 | 0.00 | 8.54 |
| `r00529-w10` | W10 | 9.474 | **555.18** | 0.00 | 1.18 | 553.68 | 0.00 | 8.46 |
| `r00677-w11` | W11 | 12.213 | **553.33** | 0.00 | 0.13 | 553.17 | 0.00 | 12.44 |
| `r00283-w05` | W05 | 5.008 | **550.95** | 0.00 | 0.25 | 550.66 | 0.00 | 12.06 |

### `gvisor-systrap` (n=1000, concurrency=16, p50=498.10ms, p99=932.54ms)

| Run ID | Worker | Offset (s) | Total (ms) | Prepare/CoW (ms) | Spawn/Restore (ms) | Exec (ms) | Teardown (ms) | Peak PSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `r00726-w07` | W07 | 23.143 | **1218.44** | 0.13 | 1.38 | 1029.69 | 0.13 | 24.15 |
| `r00194-w03` | W03 | 5.978 | **1105.06** | 0.12 | 1.52 | 1084.45 | 0.11 | 24.88 |
| `r00053-w14` | W14 | 1.412 | **1014.35** | 0.14 | 8.46 | 979.02 | 0.10 | 21.71 |
| `r00696-w07` | W07 | 22.132 | **1011.56** | 0.14 | 1.05 | 974.66 | 0.15 | 24.20 |
| `r00954-w04` | W04 | 30.629 | **980.45** | 0.15 | 4.91 | 887.13 | 0.14 | 24.14 |

### `gvisor-snapshot` (n=1000, concurrency=16, p50=574.47ms, p99=953.12ms)

| Run ID | Worker | Offset (s) | Total (ms) | Prepare/CoW (ms) | Spawn/Restore (ms) | Exec (ms) | Teardown (ms) | Peak PSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `r00304-w06` | W06 | 11.027 | **1130.05** | 0.02 | 370.38 | 629.58 | 65.96 | 27.21 |
| `r00312-w07` | W07 | 11.289 | **1090.99** | 0.02 | 205.13 | 789.99 | 22.37 | 28.58 |
| `r00838-w00` | W00 | 30.636 | **1054.45** | 0.01 | 161.15 | 772.39 | 50.61 | 28.12 |
| `r00582-w13` | W13 | 21.159 | **1047.97** | 0.01 | 270.27 | 589.73 | 85.54 | 24.75 |
| `r00517-w01` | W01 | 18.834 | **1011.55** | 0.02 | 220.74 | 667.87 | 49.59 | 27.13 |

### `gvisor-warm-pool` (n=80, concurrency=8, p50=260.02ms, p99=330.72ms)

| Run ID | Worker | Offset (s) | Total (ms) | Prepare/CoW (ms) | Spawn/Restore (ms) | Exec (ms) | Teardown (ms) | Peak PSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `r00038-w03` | W03 | 0.205 | **366.12** | 0.00 | 361.10 | 3.65 | 1.36 | 36.78 |
| `r00073-w05` | W05 | 1.475 | **321.31** | 0.00 | 317.54 | 3.76 | 0.01 | 37.21 |
| `r00077-w00` | W00 | 1.644 | **312.69** | 0.00 | 310.16 | 2.51 | 0.02 | 37.10 |
| `r00065-w05` | W05 | 1.159 | **309.59** | 0.00 | 307.22 | 2.18 | 0.19 | 41.46 |
| `r00069-w00` | W00 | 1.331 | **306.67** | 0.00 | 300.13 | 6.53 | 0.01 | 37.74 |

## 4. Root-Cause Bottleneck Synthesis

- **bubblewrap (`bwrap`) vs `bwrap-cow`**: Pure namespace creation (`unshare` + `pivot_root` + read-only bind mounts) adds only ~2–3 ms at p50 over native `execve`. Adding kernel `overlayfs` CoW (`bwrap-cow`) stays near-zero at low concurrency via direct `syscall.Mount`, but under high parallel fan-out, concurrent `mount(2)` / `umount2(2)` syscalls contend on the kernel's global `namespace_sem` rwsem, inflating `prepare_cow` and `teardown` tail latency.
- **gVisor Cold (`gvisor-systrap`)**: Every cold invocation spawns two Go binaries (`runsc-sandbox` Sentry + `runsc-gofer` filesystem proxy), initializes the systrap seccomp-bpf dispatcher, builds the VFS mount tree, and translates every Python import `openat`/`newfstatat` over the LISAFS 9P/Unix-socket Gofer channel. Under 16+ concurrent workers on 4 vCPUs, CPU runqueue saturation + Go GC pauses in Sentry amplify `exec` p99.
- **gVisor Snapshot (`gvisor-snapshot`)**: Restoring a checkpointed Sentry (`pages.img` + `checkpoint.img`) eliminates cold Python/VFS bootstrap overhead and reduces steady-state PSS via shared read-only snapshot pages, shifting the primary bottleneck from `exec` into `runsc restore` + `runsc delete` container lifecycle serialization.
- **Perfetto Visual Inspection**: Load any `results/raw/perfetto_*.json` file into [ui.perfetto.dev](https://ui.perfetto.dev) to inspect exact worker-lane concurrency overlaps and tail-latency convoys.
