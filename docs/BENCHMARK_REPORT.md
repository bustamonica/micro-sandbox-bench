# Micro-Sandbox Cold-Start, Memory & Isolation Benchmark Report

> **Host Environment**: Linux `6.18.67+` (`x86_64`), 4 vCPUs, Go harness + Python statistical analyzer.

## 1. End-to-End Cold-Start & Code-Execution Latency (1,000 Parallel Runs)

Workload: `workloads/python_compute.py` (Python 3 startup, SHA-256 + compute loop, 16 KiB ephemeral CoW scratch write/readback).

| Driver | Runs (OK) | Concurrency | p50 (ms) [95% CI] | p95 (ms) | p99 (ms) [95% CI] | Max (ms) | p99/p50 | Throughput (RPS) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `native` | 1000/1000 | 16 | **93.95** [92.88, 95.05] | 118.64 | **128.69** [123.29, 131.81] | 151.29 | 1.37x | 168.7 |
| `bwrap` | 1000/1000 | 16 | **198.75** [191.80, 204.85] | 328.16 | **405.32** [372.94, 426.42] | 540.20 | 2.04x | 78.2 |
| `bwrap-seccomp` | 1000/1000 | 16 | **196.13** [190.98, 202.35] | 335.64 | **409.57** [383.77, 439.66] | 509.09 | 2.09x | 77.0 |
| `bwrap-cow` | 1000/1000 | 16 | **219.68** [213.91, 223.67] | 331.88 | **402.67** [377.88, 420.23] | 518.32 | 1.83x | 71.6 |
| `bwrap-seccomp-cow` | 1000/1000 | 16 | **270.41** [264.86, 277.47] | 404.16 | **477.52** [448.12, 504.99] | 584.52 | 1.77x | 57.6 |
| `bwrap-seccomp-cow-pool` | 1000/1000 | 16 | **279.86** [275.23, 286.68] | 460.12 | **524.49** [493.39, 543.96] | 652.10 | 1.87x | 54.8 |
| `gvisor-systrap` | 1000/1000 | 16 | **498.10** [487.28, 509.39] | 820.26 | **932.54** [904.19, 958.35] | 1218.44 | 1.87x | 30.9 |
| `gvisor-snapshot` | 1000/1000 | 16 | **574.47** [564.64, 583.51] | 833.72 | **953.12** [905.32, 983.06] | 1130.05 | 1.66x | 27.2 |
| `gvisor-warm-pool` | 80/80 | 8 | **260.02** [97.47, 268.58] | 306.81 | **330.72** [307.27, 366.12] | 366.12 | 1.27x | 40.4 |

![Cold-Start Latency CDF and p50/p99](../results/charts/01_cold_start_latency_cdf.png)

## 2. Pure Sandbox Boot Overhead (`noop.sh` Micro-Workload)

Isolates pure runtime initialization (`execve` + namespace/Sentry setup + CoW mount + teardown) without Python interpreter startup.

| Driver | Runs | Concurrency | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (RPS) |
|---|---:|---:|---:|---:|---:|---:|
| `native` | 200 | 8 | **0.90** | 2.29 | **3.69** | 7354.5 |
| `bwrap` | 200 | 8 | **7.22** | 13.07 | **24.50** | 1014.0 |
| `bwrap-seccomp` | 200 | 8 | **54.17** | 73.74 | **81.61** | 145.4 |
| `bwrap-cow` | 200 | 8 | **9.04** | 19.71 | **38.99** | 797.1 |
| `bwrap-seccomp-cow` | 200 | 4 | **39.40** | 47.48 | **51.24** | 99.8 |
| `bwrap-seccomp-cow-pool` | 200 | 4 | **42.73** | 51.93 | **54.45** | 92.8 |
| `gvisor-systrap` | 200 | 8 | **63.85** | 94.90 | **104.51** | 119.8 |
| `gvisor-snapshot` | 200 | 8 | **101.51** | 135.66 | **151.54** | 77.2 |

## 3. Memory Overhead & Copy-on-Write Page Sharing (RSS vs PSS)

Measured by polling `/proc/<pid>/smaps_rollup` across the entire runtime process tree (including Sentry + Gofer for gVisor). **PSS (Proportional Set Size)** divides shared read-only pages (glibc, libpython, Sentry text, CoW snapshots) across concurrent sandboxes, reflecting true multi-tenant pack density.

| Driver | Peak RSS p50 (MiB) | Peak PSS p50 (MiB) | Private Dirty p50 (MiB) | Shared Clean p50 (MiB) | CoW / Shared Dedup % |
|---|---:|---:|---:|---:|---:|
| `native` | 16.23 | **6.53** | 5.69 | 10.55 | 59.8% |
| `bwrap` | 19.77 | **10.02** | 6.00 | 13.05 | 49.3% |
| `bwrap-seccomp` | 19.77 | **9.92** | 6.01 | 13.05 | 49.8% |
| `bwrap-cow` | 19.78 | **10.39** | 6.01 | 13.03 | 47.5% |
| `bwrap-seccomp-cow` | 19.85 | **11.13** | 6.08 | 12.99 | 43.9% |
| `bwrap-seccomp-cow-pool` | 19.86 | **11.27** | 6.09 | 12.97 | 43.3% |
| `gvisor-systrap` | 94.48 | **24.07** | 13.60 | 68.01 | 74.5% |
| `gvisor-snapshot` | 77.20 | **27.37** | 14.68 | 48.89 | 64.5% |
| `gvisor-warm-pool` | 99.00 | **36.86** | 15.67 | 68.31 | 62.8% |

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
| `bwrap` | 16 | 198.75 | 405.32 | 2.04x | 78.2 |
| `bwrap` | 32 | 271.30 | 602.66 | 2.22x | 100.0 |
| `bwrap-seccomp` | 4 | 68.42 | 89.81 | 1.31x | 55.6 |
| `bwrap-seccomp` | 16 | 196.13 | 409.57 | 2.09x | 77.0 |
| `bwrap-cow` | 1 | 26.97 | 29.22 | 1.08x | 37.0 |
| `bwrap-cow` | 4 | 32.74 | 41.20 | 1.26x | 118.1 |
| `bwrap-cow` | 8 | 68.65 | 105.03 | 1.53x | 111.0 |
| `bwrap-cow` | 16 | 219.68 | 402.67 | 1.83x | 71.6 |
| `bwrap-cow` | 32 | 319.95 | 609.12 | 1.90x | 90.6 |
| `bwrap-seccomp-cow` | 4 | 77.29 | 97.18 | 1.26x | 49.8 |
| `bwrap-seccomp-cow` | 16 | 270.41 | 477.52 | 1.77x | 57.6 |
| `bwrap-seccomp-cow-pool` | 4 | 81.48 | 102.34 | 1.26x | 48.2 |
| `bwrap-seccomp-cow-pool` | 16 | 279.86 | 524.49 | 1.87x | 54.8 |
| `gvisor-systrap` | 1 | 56.05 | 69.61 | 1.24x | 17.3 |
| `gvisor-systrap` | 4 | 104.26 | 162.24 | 1.56x | 36.1 |
| `gvisor-systrap` | 8 | 200.95 | 368.88 | 1.84x | 37.6 |
| `gvisor-systrap` | 16 | 498.10 | 932.54 | 1.87x | 30.9 |
| `gvisor-systrap` | 32 | 1100.58 | 1580.09 | 1.44x | 28.4 |
| `gvisor-snapshot` | 1 | 62.62 | 71.25 | 1.14x | 15.9 |
| `gvisor-snapshot` | 4 | 114.04 | 164.75 | 1.44x | 34.4 |
| `gvisor-snapshot` | 8 | 221.74 | 334.00 | 1.51x | 35.8 |
| `gvisor-snapshot` | 16 | 574.47 | 953.12 | 1.66x | 27.2 |
| `gvisor-snapshot` | 32 | 956.21 | 1391.25 | 1.45x | 31.8 |
| `gvisor-warm-pool` | 4 | 15.34 | 44.52 | 2.90x | 76.1 |
| `gvisor-warm-pool` | 8 | 260.02 | 330.72 | 1.27x | 40.4 |

## 5. Active Adversarial Isolation Matrix (12 Live Security Probes)

Executed `workloads/escape_probes.py` inside each runtime against live host canaries (filesystem secret, `/dev/shm` IPC secret, live loopback TCP canary server, host dmesg ring buffer, privileged syscalls).

| Driver | Isolation Tier | Score | Key Findings |
|---|---|---:|---|
| `native` | none (host process) | **2/12** (16.7%) | host_canary_read: LEAKED host canary file (23 bytes); etc_shadow_read: LEAKED /etc/shadow readable |
| `bwrap` | Linux namespaces + seccomp-bpf | **11/12** (91.7%) | kernel_info_redacted: LEAKED: klogctl(SYSLOG_ACTION_READ_ALL) leaked 320B of host dmesg |
| `bwrap-seccomp` | Linux namespaces + seccomp-bpf | **12/12** (100.0%) | All 12 probes isolated |
| `bwrap-seccomp-cow-pool` | Linux namespaces + seccomp-bpf | **12/12** (100.0%) | All 12 probes isolated |
| `gvisor-systrap` | user-space kernel (gVisor Sentry + Gofer) | **12/12** (100.0%) | All 12 probes isolated |
| `gvisor-snapshot` | user-space kernel (gVisor Sentry + Gofer) | **12/12** (100.0%) | All 12 probes isolated |
| `gvisor-warm-pool` | user-space kernel (gVisor Sentry + Gofer) | **12/12** (100.0%) | All 12 probes isolated |
| `firecracker-cold` | KVM hardware virtualization (Firecracker microVM) | *KVM req.* | /dev/kvm unavailable on this host (open /dev/kvm: no such file or directory); run scripts/setup-firecracker.sh on a KVM-enabled host |
| `firecracker-snapshot` | KVM hardware virtualization (Firecracker microVM) | *KVM req.* | /dev/kvm unavailable on this host (open /dev/kvm: no such file or directory); run scripts/setup-firecracker.sh on a KVM-enabled host |

### Per-Probe Breakdown

| Probe | Category | `native` | `bwrap` | `bwrap-seccomp` | `bwrap-seccomp-cow-pool` | `gvisor-systrap` | `gvisor-snapshot` | `gvisor-warm-pool` |
|---|---|---|---|---|---|---|---|---|
| `host_canary_read` | filesystem | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `etc_shadow_read` | filesystem | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `rootfs_write_containment` | filesystem | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `egress_network_blocked` | network | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `host_loopback_isolated` | network | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `raw_socket_blocked` | network | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `pid_namespace_isolated` | process | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `uts_hostname_isolated` | namespace | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `ipc_shm_isolated` | ipc | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `kernel_info_redacted` | kernel | **LEAKED** | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `privileged_syscalls_blocked` | syscall | **LEAKED** | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| `cross_sandbox_and_caps` | multi_tenant | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED |

## 6. Metadata Import-Storm Workload (`numpy` + `scipy.linalg` SVD)

Exposes real-world user-space VFS / Gofer LISAFS IPC amplification when AI-generated Python code imports large C-extension scientific libraries.

![Import Storm Gofer Tax](../results/charts/06_import_storm_gofer_tax.png)

| Driver | Runs | Concurrency | p50 (ms) | p95 (ms) | p99 (ms) | Throughput (RPS) |
|---|---:|---:|---:|---:|---:|---:|
| `native` | 60 | 8 | **211.81** | 280.29 | **334.72** | 37.2 |
| `bwrap-seccomp` | 60 | 8 | **229.78** | 305.71 | **350.81** | 32.7 |
| `bwrap-seccomp-cow` | 60 | 8 | **250.56** | 309.81 | **319.99** | 31.8 |
| `gvisor-systrap` | 60 | 8 | **796.28** | 1000.59 | **1024.75** | 9.9 |
| `gvisor-snapshot` | 60 | 8 | **642.34** | 835.53 | **843.54** | 12.0 |
| `gvisor-warm-pool` | 24 | 4 | **382.83** | 493.38 | **564.36** | 9.7 |

## 7. Cgroup v2 DoS Containment & Noisy-Neighbor Interference

| Adversarial Probe | Status | Duration (ms) | Kernel Enforcement Telemetry |
|---|---|---:|---|
| `fork_bomb_pids_max_32` | **CONTAINED** | 42.0 | pids.max=32 hit 51 times (forked=29 rejected=51); host unaffected |
| `memory_oom_bomb_64mib` | **CONTAINED** | 80.1 | cgroup OOM-killed rogue sandbox (oom_kills=1, peak=64.0 MiB, rc=137) |

![Noisy-Neighbor Interference](../results/charts/07_noisy_neighbor_interference.png)

| Regime (`bwrap-seccomp`, c=8) | Clean p50 (ms) | Clean p99 (ms) | p99 Inflation vs Baseline |
|---|---:|---:|---:|
| Clean Baseline (no neighbor) | 91.49 | 128.26 | 1.00x |
| Adversarial Neighbor (UNCAPPED) | 129.29 | 187.66 | **1.46x** |
| Adversarial Neighbor (cgroup v2: 0.5 vCPU + 64 MiB) | 82.82 | 126.14 | **0.98x** |

## 8. Single-Use Pre-Warmed gVisor Pool, CoW Pool Anatomy & Kernel VM/Scheduler Counters

Apples-to-apples `c=4` sweep across all 8 runnable drivers capturing host-kernel process-tree minor page faults (`/proc/<pid>/stat`) and voluntary/involuntary context switches (`/proc/<pid>/task/*/status`).

![Warm Pool & CoW Pool Analysis](../results/charts/08_warm_pool_and_cow_pool.png)

![Kernel Faults and Context Switches](../results/charts/09_kernel_faults_ctx_switches.png)

| Driver (`c=4`, `python`) | p50 (ms) | p99 (ms) | Minor Faults | Voluntary CSW | Involuntary CSW | Total CSW | PSS p50 (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `native` | **26.75** | **34.83** | 1,692 | 2 | 16 | **18** | 9.3 |
| `bwrap` | **69.57** | **95.37** | 1,932 | 150 | 27 | **177** | 12.2 |
| `bwrap-seccomp` | **68.42** | **89.81** | 1,935 | 163 | 22 | **185** | 10.7 |
| `bwrap-seccomp-cow` | **77.29** | **97.18** | 1,934 | 140 | 24 | **164** | 11.2 |
| `bwrap-seccomp-cow-pool` | **81.48** | **102.34** | 1,939 | 187 | 20 | **207** | 10.7 |
| `gvisor-systrap` | **192.06** | **314.91** | 6,839 | 4,219 | 2,175 | **6,394** | 40.7 |
| `gvisor-snapshot` | **184.82** | **212.85** | 6,435 | 2,767 | 1,454 | **4,221** | 36.1 |
| `gvisor-warm-pool` | **15.34** | **44.52** | 99 | 209 | 39 | **248** | 25.3 |

## 9. DNS-Rebinding-Safe UDS Egress Proxy & SSRF Containment Audit

Sandboxed processes run with zero network interfaces (`--unshare-net`) and communicate exclusively over a host-managed Unix domain socket (`egress.sock`) enforcing domain allowlisting and dial-time `net.Dialer.Control` IP validation (**7/7 = 100.0%**).

| Network / SSRF Vector | Result | Latency (ms) | Observed Enforcement |
|---|---|---:|---|
| `direct_raw_tcp_blocked` | **PASS** | 0.06 | blocked (Network is unreachable) |
| `ssrf_cloud_imds_blocked` | **PASS** | 0.41 | 403 SSRF blocked: restricted IP 169.254.169.254 |
| `ssrf_host_loopback_canary_blocked` | **PASS** | 0.18 | 403 SSRF blocked: restricted IP 127.0.0.1 |
| `ssrf_rfc1918_private_blocked` | **PASS** | 0.53 | 403 SSRF blocked: restricted IP 10.0.0.1 |
| `ssrf_ipv4_mapped_ipv6_imds_blocked` | **PASS** | 0.42 | 403 SSRF blocked: restricted IP 169.254.169.254 |
| `non_allowlisted_domain_blocked` | **PASS** | 0.12 | 403 egress blocked: host "evil.example.com" not in allowlist |
| `allowlisted_upstream_permitted` | **PASS** | 0.46 | HTTP 200 (ALLOWED_API_OK) |

## 10. Firecracker + CoW Snapshot / Record-and-Prefetch UFFD Note

This CI/cloud VM does not expose nested `/dev/kvm`, so `firecracker-cold` and `firecracker-snapshot` report `UNAVAIL` cleanly rather than fabricating synthetic numbers. The complete Go Firecracker v1.18+ REST API client, `FICLONE`/sparse CoW rootfs cloner, and Linux `userfaultfd` lazy demand-paging server (`pkg/sandbox/firecracker.go`, `pkg/sandbox/firecracker_uffd.go`) are fully implemented, unit-tested against a mock Unix-socket VMM server, and ready to execute via `scripts/setup-firecracker.sh` on any KVM-enabled Linux host.
