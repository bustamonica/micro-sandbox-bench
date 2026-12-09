# Micro-Sandbox Cold-Start, Memory & Isolation Benchmark Report

> **Host Environment**: Linux `6.18.67+` (`x86_64`), 4 vCPUs, Go harness + Python statistical analyzer.

## 1. End-to-End Cold-Start & Code-Execution Latency (1,000 Parallel Runs)

Workload: `workloads/python_compute.py` (Python 3 startup, SHA-256 + compute loop, 16 KiB ephemeral CoW scratch write/readback).

| Driver | Runs (OK) | Concurrency | p50 (ms) [95% CI] | p95 (ms) | p99 (ms) [95% CI] | Max (ms) | p99/p50 | Throughput (RPS) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `native` | 1000/1000 | 16 | **93.95** [92.88, 95.05] | 118.64 | **128.69** [123.29, 131.81] | 151.29 | 1.37x | 168.7 |
| `bwrap` | 1000/1000 | 16 | **113.05** [110.91, 116.48] | 173.79 | **206.23** [195.30, 214.99] | 250.44 | 1.82x | 138.4 |
| `bwrap-cow` | 1000/1000 | 16 | **121.87** [118.36, 125.33] | 174.61 | **194.50** [187.87, 198.01] | 215.53 | 1.60x | 130.7 |
| `gvisor-systrap` | 1000/1000 | 16 | **498.10** [487.28, 509.39] | 820.26 | **932.54** [904.19, 958.35] | 1218.44 | 1.87x | 30.9 |
| `gvisor-snapshot` | 1000/1000 | 16 | **543.83** [531.63, 556.46] | 806.17 | **940.99** [876.85, 975.37] | 1088.44 | 1.73x | 28.6 |

![Cold-Start Latency CDF and p50/p99](../results/charts/01_cold_start_latency_cdf.png)

## 2. Pure Sandbox Boot Overhead (`noop.sh` Micro-Workload)

Isolates pure runtime initialization (`execve` + namespace/Sentry setup + CoW mount + teardown) without Python interpreter startup.

| Driver | Runs | Concurrency | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (RPS) |
|---|---:|---:|---:|---:|---:|---:|
| `native` | 200 | 8 | **0.90** | 2.29 | **3.69** | 7354.5 |
| `bwrap` | 200 | 8 | **7.22** | 13.07 | **24.50** | 1014.0 |
| `bwrap-cow` | 200 | 8 | **9.04** | 19.71 | **38.99** | 797.1 |
| `gvisor-systrap` | 200 | 8 | **63.85** | 94.90 | **104.51** | 119.8 |
| `gvisor-snapshot` | 200 | 8 | **101.51** | 135.66 | **151.54** | 77.2 |

## 3. Memory Overhead & Copy-on-Write Page Sharing (RSS vs PSS)

Measured by polling `/proc/<pid>/smaps_rollup` across the entire runtime process tree (including Sentry + Gofer for gVisor). **PSS (Proportional Set Size)** divides shared read-only pages (glibc, libpython, Sentry text, CoW snapshots) across concurrent sandboxes, reflecting true multi-tenant pack density.

| Driver | Peak RSS p50 (MiB) | Peak PSS p50 (MiB) | Private Dirty p50 (MiB) | Shared Clean p50 (MiB) | CoW / Shared Dedup % |
|---|---:|---:|---:|---:|---:|
| `native` | 16.23 | **6.53** | 5.69 | 10.55 | 59.8% |
| `bwrap` | 19.57 | **6.91** | 5.78 | 13.60 | 64.7% |
| `bwrap-cow` | 19.59 | **7.07** | 5.79 | 13.59 | 63.9% |
| `gvisor-systrap` | 94.48 | **24.07** | 13.60 | 68.01 | 74.5% |
| `gvisor-snapshot` | 77.15 | **27.21** | 14.67 | 48.87 | 64.7% |

![Memory Overhead PSS vs RSS](../results/charts/04_memory_overhead_pss_vs_rss.png)

## 4. Concurrency Scaling Sweep

![Concurrency Scaling](../results/charts/03_concurrency_scaling.png)

| Driver | Concurrency | p50 (ms) | p99 (ms) | p99/p50 | Throughput (RPS) |
|---|---:|---:|---:|---:|---:|
| `native` | 1 | 21.17 | 23.39 | 1.10x | 47.0 |
| `native` | 4 | 21.46 | 25.41 | 1.18x | 183.1 |
| `native` | 8 | 42.91 | 68.28 | 1.59x | 178.0 |
| `native` | 16 | 93.95 | 128.69 | 1.37x | 168.7 |
| `native` | 32 | 152.45 | 258.37 | 1.69x | 179.1 |
| `bwrap` | 1 | 26.42 | 27.39 | 1.04x | 37.8 |
| `bwrap` | 4 | 32.08 | 44.68 | 1.39x | 118.2 |
| `bwrap` | 8 | 64.38 | 106.63 | 1.66x | 116.6 |
| `bwrap` | 16 | 113.05 | 206.23 | 1.82x | 138.4 |
| `bwrap` | 32 | 271.30 | 602.66 | 2.22x | 100.0 |
| `bwrap-cow` | 1 | 26.97 | 29.22 | 1.08x | 37.0 |
| `bwrap-cow` | 4 | 32.74 | 41.20 | 1.26x | 118.1 |
| `bwrap-cow` | 8 | 68.65 | 105.03 | 1.53x | 111.0 |
| `bwrap-cow` | 16 | 121.87 | 194.50 | 1.60x | 130.7 |
| `bwrap-cow` | 32 | 319.95 | 609.12 | 1.90x | 90.6 |
| `gvisor-systrap` | 1 | 56.05 | 69.61 | 1.24x | 17.3 |
| `gvisor-systrap` | 4 | 104.26 | 162.24 | 1.56x | 36.1 |
| `gvisor-systrap` | 8 | 200.95 | 368.88 | 1.84x | 37.6 |
| `gvisor-systrap` | 16 | 498.10 | 932.54 | 1.87x | 30.9 |
| `gvisor-systrap` | 32 | 1100.58 | 1580.09 | 1.44x | 28.4 |
| `gvisor-snapshot` | 1 | 62.62 | 71.25 | 1.14x | 15.9 |
| `gvisor-snapshot` | 4 | 114.04 | 164.75 | 1.44x | 34.4 |
| `gvisor-snapshot` | 8 | 221.74 | 334.00 | 1.51x | 35.8 |
| `gvisor-snapshot` | 16 | 543.83 | 940.99 | 1.73x | 28.6 |
| `gvisor-snapshot` | 32 | 956.21 | 1391.25 | 1.45x | 31.8 |

## 5. Active Adversarial Isolation Matrix (12 Live Security Probes)

Executed `workloads/escape_probes.py` inside each runtime against live host canaries (filesystem secret, `/dev/shm` IPC secret, live loopback TCP canary server, host dmesg ring buffer, privileged syscalls).

| Driver | Isolation Tier | Score | Key Findings |
|---|---|---:|---|
| `native` | none (host process) | **2/12** (16.7%) | host_canary_read: LEAKED host canary file (23 bytes); etc_shadow_read: LEAKED /etc/shadow readable |
| `bwrap` | Linux namespaces + seccomp-bpf | **11/12** (91.7%) | kernel_info_redacted: LEAKED: klogctl(SYSLOG_ACTION_READ_ALL) leaked 431B of host dmesg |
| `bwrap-cow` | Linux namespaces + seccomp-bpf | **11/12** (91.7%) | kernel_info_redacted: LEAKED: klogctl(SYSLOG_ACTION_READ_ALL) leaked 431B of host dmesg |
| `gvisor-systrap` | user-space kernel (gVisor Sentry + Gofer) | **12/12** (100.0%) | All 12 probes isolated |
| `gvisor-snapshot` | user-space kernel (gVisor Sentry + Gofer) | **12/12** (100.0%) | All 12 probes isolated |
| `firecracker-cold` | KVM hardware virtualization (Firecracker microVM) | *KVM req.* | /dev/kvm unavailable on this host (open /dev/kvm: no such file or directory); run scripts/setup-firecracker.sh on a KVM-enabled host |
| `firecracker-snapshot` | KVM hardware virtualization (Firecracker microVM) | *KVM req.* | /dev/kvm unavailable on this host (open /dev/kvm: no such file or directory); run scripts/setup-firecracker.sh on a KVM-enabled host |

### Per-Probe Breakdown

| Probe | Category | `native` | `bwrap` | `bwrap-cow` | `gvisor-systrap` | `gvisor-snapshot` |
|---|---|---|---|---|---|---|
| `host_canary_read` | filesystem | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `etc_shadow_read` | filesystem | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `rootfs_write_containment` | filesystem | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `egress_network_blocked` | network | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `host_loopback_isolated` | network | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `raw_socket_blocked` | network | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `pid_namespace_isolated` | process | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `uts_hostname_isolated` | namespace | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `ipc_shm_isolated` | ipc | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `kernel_info_redacted` | kernel | **LEAKED** | **LEAKED** | **LEAKED** | BLOCKED | BLOCKED |
| `privileged_syscalls_blocked` | syscall | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `cross_sandbox_and_caps` | multi_tenant | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED |

## 6. Firecracker + CoW Snapshot / UFFD Note

This CI/cloud VM does not expose nested `/dev/kvm`, so `firecracker-cold` and `firecracker-snapshot` report `UNAVAIL` cleanly rather than fabricating synthetic numbers. The complete Go Firecracker v1.18+ REST API client, `FICLONE`/sparse CoW rootfs cloner, and Linux `userfaultfd` lazy demand-paging server (`pkg/sandbox/firecracker.go`, `pkg/sandbox/firecracker_uffd.go`) are fully implemented, unit-tested against a mock Unix-socket VMM server, and ready to execute via `scripts/setup-firecracker.sh` on any KVM-enabled Linux host.
