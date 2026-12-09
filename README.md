# Micro-Sandbox Cold-Start, Memory & Isolation Benchmark

A concurrent **Go + Python** benchmarking and security-auditing harness for evaluating micro-sandbox runtimes (**bubblewrap**, **gVisor**, and **Firecracker**) with **Copy-on-Write (CoW) snapshots** across cold-start latency (`p50`/`p99`), memory overhead (`RSS` vs `PSS` vs `Private_Dirty`), adversarial filesystem/network/kernel isolation, and bottleneck traces across **1,000 parallel code-execution runs**.

---

## Key Empirical Findings (Measured Live on Linux 6.18, 4 vCPUs)

### 1. Cold-Start & Code-Execution Latency (1,000 Parallel Runs, `c=16`, Python Workload)

| Driver | Isolation Tier | Runs (OK) | p50 (ms) [95% CI] | p99 (ms) [95% CI] | Peak RSS p50 (MiB) | Peak PSS p50 (MiB) | CoW / Shared Dedup | Throughput (RPS) | Isolation Audit |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `native` | Host process (baseline) | 1000/1000 | **93.95** [92.88, 95.05] | **128.69** [123.29, 131.81] | 16.23 | **6.53** | 59.8% | 168.7 | 2/12 (16.7%) |
| `bwrap` | Linux namespaces + `--cap-drop ALL` | 1000/1000 | **113.05** [110.91, 116.48] | **206.23** [195.30, 214.99] | 19.57 | **6.91** | 64.7% | 138.4 | 11/12 (91.7%) |
| `bwrap-cow` | Namespaces + kernel `overlayfs` CoW | 1000/1000 | **121.87** [118.36, 125.33] | **194.50** [187.87, 198.01] | 19.59 | **7.07** | 63.9% | 130.7 | 11/12 (91.7%) |
| `gvisor-systrap` | User-space kernel (`Sentry` + `Gofer` + `overlay2`) | 1000/1000 | **498.10** [487.28, 509.39] | **932.54** [904.19, 958.35] | 94.48 | **24.07** | **74.5%** | 30.9 | **12/12 (100%)** |
| `gvisor-snapshot` | `runsc checkpoint/restore` + `overlay2` CoW | 1000/1000 | **543.83** [531.63, 556.46] | **940.99** [876.85, 975.37] | **77.15** | **27.21** | 64.7% | 28.6 | **12/12 (100%)** |
| `firecracker-cold` / `firecracker-snapshot` | KVM microVM + `FICLONE` CoW + `userfaultfd` lazy paging | *KVM host* | Implemented & mock-tested (`pkg/sandbox/firecracker*.go`); run `scripts/setup-firecracker.sh` on any `/dev/kvm` host | — | — | — | — | — | — |

> **Pure Boot Overhead (`noop.sh`, `c=8`, `n=200`)**: `native` **0.90 ms** p50 | `bwrap` **7.22 ms** (+6.3 ms) | `bwrap-cow` **9.04 ms** (+8.1 ms) | `gvisor-systrap` **63.85 ms** | `gvisor-snapshot` **101.51 ms** (CLI lifecycle overhead).

![Cold-Start Latency CDF and p50/p99](results/charts/01_cold_start_latency_cdf.png)

### 2. Notable Systems & Security Findings

1. **Unprivileged Host `dmesg` Leak Under Shared-Kernel Namespaces**: Active adversarial probing (`workloads/escape_probes.py`) revealed that `bwrap` and `bwrap-cow` (without a seccomp-bpf syscall deny-list or `kernel.dmesg_restrict=1`) pass 11/12 isolation checks but **leak 431 bytes of the host kernel ring buffer** via `klogctl(SYSLOG_ACTION_READ_ALL)`. Both gVisor modes score **12/12 (100%)** because Sentry intercepts `syslog(2)` and returns an emulated ring buffer with zero host bytes.
2. **PSS vs. RSS Memory Deduplication**: Measuring naive `rusage.Maxrss` dramatically overstates multi-tenant sandbox cost. Across 16 concurrent `gvisor-systrap` sandboxes, median RSS is **94.48 MiB**, but true **Proportional Set Size (PSS)** is only **24.07 MiB** (**74.5% shared-page deduplication** across Sentry/Gofer text and Python libraries).
3. **Concurrency Crossover (`c=32`)**: Under low-to-moderate concurrency (`c=1..16`), `gvisor-snapshot` incurs extra CLI/state-dir overhead (`restore` + `exec` + `delete --force`) relative to single-shot `runsc run`. Under heavy over-subscription (`c=32` on 4 vCPUs), `gvisor-snapshot` **overtakes cold `gvisor-systrap`** in both latency (**956 ms vs 1,101 ms p50; 1,391 ms vs 1,580 ms p99**) and throughput (**31.8 vs 28.4 RPS**) while cutting RSS by 18.4%.
4. **Kernel Syscall Amplification (`strace -f -c`)**: Running the exact same Python workload triggers **989** host syscalls natively, **1,643** under `bwrap`, and **5,813** under `gvisor-systrap` (59.0% spent in `futex` from Sentry's Go scheduler and Gofer LISAFS IPC).
5. **OverlayFS `namespace_sem` Contention**: Direct `syscall.Mount("overlay", ...)` keeps `bwrap-cow` setup at **0.08 ms p50**, but under 16 parallel workers p99 climbs to **17.25 ms prepare / 38.16 ms teardown** as concurrent `mount(2)`/`umount2(2)` calls contend on the kernel mount namespace lock.

![Concurrency Scaling](results/charts/03_concurrency_scaling.png)
![Memory Overhead PSS vs RSS](results/charts/04_memory_overhead_pss_vs_rss.png)
![Syscall Bottlenecks](results/charts/05_syscall_bottlenecks.png)

---

## Repository Structure

```
micro-sandbox-bench/
├── cmd/sandbox-bench/          # Go CLI: check, bench, isolate, trace
├── pkg/
│   ├── sandbox/                # Pluggable Driver implementations
│   │   ├── driver.go           # Core Driver interface, PhaseTimings, Capabilities
│   │   ├── native.go           # Unisolated Linux execve baseline
│   │   ├── bwrap.go            # bubblewrap + kernel overlayfs CoW driver
│   │   ├── gvisor.go           # gVisor runsc (systrap cold + checkpoint/restore snapshot)
│   │   ├── firecracker.go      # Firecracker v1.18+ Unix-socket REST client, vsock & CoW rootfs
│   │   └── firecracker_uffd.go # Linux userfaultfd lazy memory-snapshot demand pager
│   ├── cow/                    # Kernel overlayfs mount manager & FICLONE reflink CoW cloner
│   ├── metrics/                # Monotonic percentile math + /proc/<pid>/smaps_rollup RSS/PSS sampler
│   ├── harness/                # Concurrent worker-pool orchestrator + JSONL streamer
│   ├── isolation/              # Live canary host setup + 12-vector adversarial probe runner
│   └── trace/                  # Perfetto/Chrome Trace JSON exporter + strace -f -c profiler
├── workloads/
│   ├── noop.sh                 # Pure sandbox startup latency micro-workload
│   ├── python_compute.py       # Untrusted AI code-execution workload (compute + CoW scratch I/O)
│   └── escape_probes.py        # 12 active FS, network, PID, UTS, IPC, kernel & syscall escape probes
├── analysis/                   # Python statistical analysis, bootstrap CIs, charts & report builder
├── scripts/
│   ├── setup-host.sh           # Ubuntu/Debian installer for bwrap, runsc, firecracker, jailer
│   ├── setup-firecracker.sh    # KVM host setup: downloads vmlinux, builds Alpine+Python ext4 + vsock agent
│   └── run-full-suite.sh       # End-to-end 1,000-run benchmark + scaling + isolation + traces
├── configs/                    # Reference Firecracker VM config & strict seccomp profile
├── docs/
│   ├── ARCHITECTURE.md         # Deep-dive on isolation boundaries, CoW, UFFD & measurement rigor
│   ├── BENCHMARK_REPORT.md     # Full auto-generated benchmark & isolation matrix report
│   └── BOTTLENECK_TRACES.md    # 1,000-run phase waterfalls, strace hotspots & top-5 straggler traces
└── results/
    ├── raw/                    # Raw JSONL logs, isolation JSON, syscall traces & Perfetto trace.json
    └── charts/                 # Publication-grade PNG charts
```

---

## Quickstart

### 1. Install Dependencies & Build

```bash
./scripts/setup-host.sh
make build
./bin/sandbox-bench check
```

### 2. Run Unit & Race Tests (Go + Python)

```bash
make test
```

### 3. Run the Full 1,000-Parallel-Run Suite & Regenerate Reports

```bash
make bench-1000
```

Or run targeted subcommands individually:

```bash
# Concurrent benchmark (1,000 runs across 16 parallel workers)
sudo -E ./bin/sandbox-bench bench \
  --drivers native,bwrap,bwrap-cow,gvisor-systrap,gvisor-snapshot \
  --workload python --runs 1000 --concurrency 16 --sample-memory

# 12-vector active adversarial isolation audit
sudo -E ./bin/sandbox-bench isolate --out results/raw/isolation_matrix.json

# Export Perfetto / chrome://tracing timeline from 1,000-run JSONL
./bin/sandbox-bench trace \
  --from-jsonl results/raw/gvisor-systrap_python_c16_n1000.jsonl \
  --out-trace results/raw/perfetto_gvisor-systrap_c16_n1000.json

# Regenerate charts & Markdown reports
make analyze
```

### 4. Running Live Firecracker + CoW Snapshot Benchmarks on a KVM Host

On any bare-metal or nested-virtualization Linux host exposing `/dev/kvm` (e.g., AWS `c7i.metal`, GCP nested-virt VM, or local Linux workstation):

```bash
./scripts/setup-firecracker.sh
sudo -E ./bin/sandbox-bench bench \
  --drivers firecracker-cold,firecracker-snapshot \
  --workload python --runs 1000 --concurrency 16 --sample-memory
```

---

## Deep-Dive Documentation

- **[Architecture & Methodology](docs/ARCHITECTURE.md)** — isolation boundaries, `overlayfs` / `FICLONE` / `userfaultfd` CoW internals, and RSS vs. PSS accounting.
- **[Full Benchmark & Isolation Report](docs/BENCHMARK_REPORT.md)** — complete tables across `n=1000`, `noop.sh`, concurrency sweep (`c=1..32`), and all 12 security probes.
- **[Bottleneck Traces (1,000 Parallel Runs)](docs/BOTTLENECK_TRACES.md)** — per-phase waterfalls, `strace -f -c` kernel profiles, top-5 outlier straggler forensics, and Perfetto trace instructions.
