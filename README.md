# Micro-Sandbox Cold-Start, Memory & Isolation Benchmark

[![CI](https://github.com/bustamonica/micro-sandbox-bench/actions/workflows/ci.yml/badge.svg)](https://github.com/bustamonica/micro-sandbox-bench/actions/workflows/ci.yml)

A concurrent **Go + Python** benchmarking, kernel-isolation auditing, SSRF egress containment, and DoS resilience harness evaluating micro-sandbox runtimes (**bubblewrap**, **bubblewrap + compiled cBPF seccomp + `overlayfs` CoW / async mount pool**, **gVisor Sentry cold / checkpoint-restore / single-use warm pool**, and **Firecracker + CoW snapshots / `userfaultfd` record-and-prefetch**) across **1,000 parallel code-execution runs**.

---

## Key Empirical Findings (Measured Live on Linux 6.18, 4 vCPUs)

### 1. Cold-Start, CoW & Seccomp Latency (`python_compute.py`, 1,000 Parallel Runs, `c=16`)

| Driver | Isolation Tier | Runs (OK) | p50 (ms) [95% CI] | p99 (ms) [95% CI] | Peak RSS p50 | Peak PSS p50 | CoW Dedup | RPS | Isolation Audit |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `native` | Host process (baseline) | 1000/1000 | **93.95** [92.88, 95.05] | **128.69** [123.29, 131.81] | 16.23 MiB | **6.53 MiB** | 59.8% | 168.7 | 2/12 (16.7%) |
| `bwrap` | Linux namespaces + `--cap-drop ALL` | 1000/1000 | **198.75** [192.22, 206.15] | **405.32** [377.77, 429.93] | 19.77 MiB | **10.00 MiB** | 49.4% | 78.2 | 11/12 (91.7%) |
| `bwrap-seccomp` | Namespaces + **compiled cBPF seccomp** | 1000/1000 | **196.13** [189.03, 204.26] | **409.57** [376.47, 439.96] | 19.75 MiB | **9.87 MiB** | 50.0% | 77.0 | **12/12 (100%)** |
| `bwrap-cow` | Namespaces + kernel `overlayfs` CoW | 1000/1000 | **219.68** [211.79, 229.02] | **402.67** [378.80, 423.43] | 19.83 MiB | **10.36 MiB** | 47.8% | 71.6 | 11/12 (91.7%) |
| `bwrap-seccomp-cow` | Namespaces + **cBPF seccomp + `overlayfs` CoW** | 1000/1000 | **219.89** [213.68, 229.27] | **395.18** [378.88, 412.23] | 19.82 MiB | **10.29 MiB** | 48.1% | 70.6 | **12/12 (100%)** |
| `gvisor-systrap` | User-space kernel (`Sentry` + `Gofer` + `overlay2`) | 1000/1000 | **498.10** [487.28, 509.39] | **932.54** [904.19, 958.35] | 94.48 MiB | **24.07 MiB** | **74.5%** | 30.9 | **12/12 (100%)** |
| `gvisor-snapshot` | `runsc checkpoint/restore` + `overlay2` CoW | 1000/1000 | **574.47** [555.81, 591.32] | **953.12** [916.75, 991.87] | **77.15 MiB** | **27.43 MiB** | 64.4% | 27.2 | **12/12 (100%)** |
| `firecracker-cold` / `firecracker-snapshot` | KVM microVM + `FICLONE` CoW + record-and-prefetch `UFFD` | *KVM host* | Full Go VMM client + `UFFDPager` (`pkg/sandbox/firecracker*.go`, mock-tested); run `scripts/setup-firecracker.sh` on any `/dev/kvm` host | — | — | — | — | — | — |

![Cold-Start Latency CDF and p50/p99](results/charts/01_cold_start_latency_cdf.png)

### 2. Single-Use Pre-Warmed gVisor Pool & Host-Kernel VM/Scheduler Counters (`c=4`, `python_compute.py`)

Measured back-to-back across all 8 live runtimes using host-kernel process-tree counters (`/proc/<pid>/stat` + `/proc/<pid>/task/*/status`):

| Driver | p50 (ms) | p99 (ms) | Minor Page Faults | Voluntary CSW | Involuntary CSW | Total CSW | Peak PSS p50 | Isolation |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`gvisor-warm-pool`** | **15.34** | **44.52** | **99** | **206** | **42** | **248** | **25.3 MiB** | **12/12 (100%)** |
| `native` (no sandbox) | 26.75 | 34.83 | 1,692 | 2 | 16 | 18 | 9.3 MiB | 2/12 (16.7%) |
| `bwrap-seccomp` | 68.42 | 89.81 | 1,935 | 161 | 24 | 185 | 10.7 MiB | 12/12 (100%) |
| `bwrap-seccomp-cow` | 77.29 | 97.18 | 1,934 | 140 | 24 | 164 | 11.2 MiB | 12/12 (100%) |
| `bwrap-seccomp-cow-pool` | 81.48 | 102.34 | 1,939 | 186 | 21 | 207 | 10.7 MiB | 12/12 (100%) |
| `gvisor-snapshot` | 184.82 | 212.85 | 6,435 | 2,764 | 1,457 | 4,221 | 36.1 MiB | 12/12 (100%) |
| `gvisor-systrap` | 192.06 | 314.91 | 6,839 | 4,212 | 2,182 | 6,394 | 40.7 MiB | 12/12 (100%) |

![Single-Use Warm Pool & CoW Pool Anatomy](results/charts/08_warm_pool_and_cow_pool.png)
![Host-Kernel Page Faults & Context Switches](results/charts/09_kernel_faults_ctx_switches.png)

### 3. Seven Concrete Systems & Security Findings

1. **Single-Use Pre-Warmed gVisor Pool Beats Cold Unsandboxed Python (**15.3 ms vs 26.8 ms**) with 12/12 Isolation**:
   `gvisor-warm-pool` (`pkg/sandbox/gvisor_pool.go`) maintains pre-warmed `runsc --platform=systrap --network=none --host-uds=open --overlay2=root:self` containers that execute **exactly 1 untrusted request** over a host-bound read-only Unix socket and immediately self-destruct. Compared to cold `gvisor-systrap`, this cuts p50 by **12.6x** (`192.1 ms → 15.3 ms`), p99 by **7.1x** (`314.9 ms → 44.5 ms`), minor page faults by **69.1x** (`6,839 → 99`), and host context switches by **25.8x** (`6,394 → 248`), while cutting `numpy`+`scipy` import-storm p50 by **2.08x** (`796 ms → 383 ms`).
2. **DNS-Rebinding-Safe UDS Egress Proxy & 7/7 SSRF Containment (`sandbox-bench net-audit`)**:
   Instead of exposing raw container networking, `pkg/netiso/egress_proxy.go` keeps sandboxes inside `--unshare-net` (zero network interfaces) and mounts a host Unix socket (`egress.sock`) enforcing domain allowlisting plus **dial-time `net.Dialer.Control` IP validation**. Live adversarial testing inside `bwrap-seccomp` scored **7/7 (100%)** at `<0.5 ms` per request — blocking raw TCP, cloud IMDS (`169.254.169.254`), host loopback canary (`127.0.0.1`), RFC1918 (`10.0.0.1`), IPv4-mapped IPv6 IMDS (`[::ffff:169.254.169.254]`), and non-allowlisted domains while forwarding allowlisted upstreams cleanly (`HTTP 200`).
3. **Counter-Intuitive Negative Result — Async `overlayfs` Mount Pooling Hits Linux VFS `namespace_sem`**:
   Moving `mount(2)`/`umount2(2)` into an async background `OverlayPool` (`bwrap-seccomp-cow-pool`) collapsed critical-path CoW p99 by **>10,000x** (`52.58 ms → 0.004 ms` across 1,000 runs at `c=16`), yet **regressed end-to-end p99 by +9.3%** (`477.5 ms → 524.5 ms`) because `exec_ns` absorbed `+61.4 ms`. Both `bwrap`'s internal `pivot_root`/`mount` setup and background pool workers contend on the global kernel VFS `namespace_sem` rwsem — proving why production sandboxes need either idle-time pre-warmed bursts or non-mount CoW (`FICLONE`/`dm-thin`/Firecracker block snapshots).
4. **Unprivileged Host `dmesg` Leak → Closed via Compiled cBPF Seccomp (11/12 → 12/12 at ~0% Tax)**:
   Active adversarial probing (`workloads/escape_probes.py`) caught unhardened `bwrap` leaking **431 bytes of host `dmesg`** via `klogctl(SYSLOG_ACTION_READ_ALL)` and leaving `keyctl(2)` reachable. Compiling a native Linux cBPF deny-list (`pkg/seccomp/bpf.go`, 27 syscalls + `AUDIT_ARCH_X86_64` guard) and passing it via `bwrap --seccomp 3` raised `bwrap-seccomp` and `bwrap-seccomp-cow` to **12/12 (100%)** with statistically negligible latency overhead (`196.1 ms` vs `198.8 ms` p50 across 1,000 runs; identical `1,935` vs `1,932` minor page faults).
5. **Metadata Import-Storm Exposes the gVisor Gofer Tax (`numpy` + `scipy.linalg` SVD)**:
   Importing scientific C-extensions triggers hundreds of `openat`/`newfstatat` metadata syscalls. `bwrap-seccomp` adds only **+8.5%** over native (`229.8 ms` vs `211.8 ms`), whereas cold `gvisor-systrap` hits **796.3 ms** (**3.76x amplification**) due to Sentry → Gofer LISAFS IPC; `gvisor-snapshot` drops this to **642.3 ms** (`-19.3%`) and `gvisor-warm-pool` cuts it further to **382.8 ms** (`-51.9%`).
6. **Atomic Cgroup v2 DoS & Noisy-Neighbor Containment (`clone3(CLONE_INTO_CGROUP)`)**:
   Using `SysProcAttr{UseCgroupFD: true}` eliminates the post-`Start()` fork race and atomically enforces resource ceilings from instruction 0:
   - **Fork bomb (`pids.max=32`)**: **CONTAINED** in `42.0 ms` (51 forks rejected; host untouched).
   - **OOM bomb (`memory.max=64 MiB`, `swap=0`)**: **CONTAINED** in `80.1 ms` (kernel OOM-killed rogue sandbox at exact `64.0 MiB` peak, `oom_kills=1, rc=137`).
   - **Noisy-neighbor interference**: An uncapped 4-worker CPU/memory churner inflated clean-tenant p99 by **1.46x** (`128.3 ms → 187.7 ms`); confining it via `CLONE_INTO_CGROUP` (`0.5 vCPU + 64 MiB`) eliminated the tail inflation completely (**0.98x**, `126.1 ms`).
7. **PSS vs. RSS Pack Density & Kernel Syscall Amplification (`strace -f -c`)**:
   Across 16 parallel `gvisor-systrap` sandboxes, median RSS is **94.48 MiB**, but true **Proportional Set Size (PSS)** is only **24.07 MiB** (**74.5% shared-page deduplication**). Running the same Python payload invokes **989** host syscalls natively, **1,643** under `bwrap`, and **5,813** under `gvisor-systrap` (59.0% spent in `futex` from Sentry Go scheduling and Gofer IPC).

![Import Storm Gofer Tax](results/charts/06_import_storm_gofer_tax.png)
![Noisy-Neighbor Interference](results/charts/07_noisy_neighbor_interference.png)
![Memory Overhead PSS vs RSS](results/charts/04_memory_overhead_pss_vs_rss.png)
![Syscall Bottlenecks](results/charts/05_syscall_bottlenecks.png)

---

## Repository Structure

```
micro-sandbox-bench/
├── .github/workflows/ci.yml    # GitHub Actions CI: go vet, -race tests, pytest, live bwrap-seccomp smoke
├── cmd/sandbox-bench/          # Go CLI: check, bench, isolate, dos, net-audit, trace
├── pkg/
│   ├── sandbox/                # Drivers: native, bwrap(+seccomp+cow+pool), gVisor(+snapshot+warm-pool), Firecracker(+UFFD)
│   ├── seccomp/                # Zero-dependency Linux cBPF seccomp bytecode compiler (x86_64/arm64)
│   ├── cgroup/                 # Linux cgroup v2 leaf controller with atomic clone3(CLONE_INTO_CGROUP)
│   ├── cow/                    # Kernel overlayfs mount manager, async OverlayPool & FICLONE CoW cloner
│   ├── netiso/                 # DNS-rebinding-safe host UDS HTTP/CONNECT egress proxy with dial-time IP guard
│   ├── metrics/                # Monotonic percentile stats + /proc smaps_rollup + host-kernel fault/CSW counters
│   ├── harness/                # Concurrent worker-pool orchestrator + JSONL streamer
│   ├── isolation/              # 12-vector escape probe runner, cgroup DoS suite & 7-vector SSRF net-audit
│   └── trace/                  # Perfetto/Chrome Trace JSON exporter + strace -f -c profiler
├── workloads/                  # noop.sh, python_compute.py, python_import_storm.py, escape_probes.py
├── analysis/                   # Bootstrap CI statistics, matplotlib chart suite, report generator & tests
├── scripts/                    # setup-host.sh, setup-firecracker.sh (KVM), run-full-suite.sh
├── configs/                    # Reference Firecracker VM config & strict seccomp profile
├── docs/
│   ├── ARCHITECTURE.md         # Isolation boundaries, CoW/UFFD internals & RSS vs PSS methodology
│   ├── BENCHMARK_REPORT.md     # Full auto-generated tables, import-storm, isolation & DoS results
│   ├── BOTTLENECK_TRACES.md    # 1,000-run phase waterfalls, strace hotspots & top-5 straggler forensics
│   └── ENGINEERING_NOTES.md    # Runtime decision matrix & real systems debugging war stories
└── results/
    ├── raw/                    # Compact summary JSONs, isolation audit, DoS, SSRF net-audit & syscall profiles
    └── charts/                 # 9 publication-grade PNG charts
```

---

## Quickstart

```bash
# 1. Install dependencies & build
./scripts/setup-host.sh
make build
./bin/sandbox-bench check

# 2. Run Go (-race) & Python unit tests
make test

# 3. Run targeted suites
sudo -E ./bin/sandbox-bench bench --drivers native,bwrap-seccomp,bwrap-seccomp-cow,gvisor-systrap --workload python --runs 1000 --concurrency 16 --sample-memory
sudo -E ./bin/sandbox-bench bench --drivers native,bwrap-seccomp,gvisor-systrap,gvisor-snapshot --workload import-storm --runs 60 --concurrency 8
sudo -E ./bin/sandbox-bench isolate --out results/raw/isolation_matrix.json
sudo -E ./bin/sandbox-bench dos --out results/raw/dos_noisy_neighbor.json
./bin/sandbox-bench net-audit --out results/raw/net_ssrf_audit.json

# 4. Regenerate all charts & Markdown reports
make analyze
```

### Running Live Firecracker + Record-and-Prefetch UFFD on a KVM Host

On any Linux host exposing `/dev/kvm` (bare metal or nested-virtualization VM):

```bash
./scripts/setup-firecracker.sh
sudo -E ./bin/sandbox-bench bench \
  --drivers firecracker-cold,firecracker-snapshot \
  --workload python --runs 1000 --concurrency 16 --sample-memory
```

---

## Documentation

- **[Architecture & Methodology](docs/ARCHITECTURE.md)**
- **[Full Benchmark, Isolation & DoS Report](docs/BENCHMARK_REPORT.md)**
- **[Bottleneck Traces Across 1,000 Parallel Runs](docs/BOTTLENECK_TRACES.md)**
- **[Engineering Decision Matrix & War Stories](docs/ENGINEERING_NOTES.md)**
