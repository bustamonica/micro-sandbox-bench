#!/usr/bin/env python3
"""Publication-grade matplotlib chart generator for micro-sandbox-bench."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from analyze import RunStats, analyze_jsonl, load_jsonl

DRIVER_ORDER = [
    "native",
    "bwrap",
    "bwrap-seccomp",
    "bwrap-cow",
    "bwrap-seccomp-cow",
    "bwrap-seccomp-cow-pool",
    "gvisor-systrap",
    "gvisor-snapshot",
    "gvisor-warm-pool",
    "firecracker-cold",
    "firecracker-snapshot",
]

DRIVER_COLORS = {
    "native": "#64748b",
    "bwrap": "#2563eb",
    "bwrap-seccomp": "#1d4ed8",
    "bwrap-cow": "#0891b2",
    "bwrap-seccomp-cow": "#0e7490",
    "bwrap-seccomp-cow-pool": "#0284c7",
    "gvisor-systrap": "#d97706",
    "gvisor-snapshot": "#059669",
    "gvisor-warm-pool": "#10b981",
    "firecracker-cold": "#dc2626",
    "firecracker-snapshot": "#7c3aed",
}


def setup_style() -> None:
    plt.rcParams.update(
        {
            "figure.facecolor": "#ffffff",
            "axes.facecolor": "#ffffff",
            "axes.edgecolor": "#cbd5e1",
            "axes.grid": True,
            "grid.color": "#e2e8f0",
            "grid.linestyle": "--",
            "grid.linewidth": 0.7,
            "font.size": 10,
            "axes.titlesize": 12,
            "axes.titleweight": "bold",
            "axes.labelsize": 10,
            "legend.frameon": True,
            "legend.facecolor": "#ffffff",
            "legend.edgecolor": "#e2e8f0",
        }
    )


def sort_drivers(names: List[str]) -> List[str]:
    rank = {d: i for i, d in enumerate(DRIVER_ORDER)}
    return sorted(names, key=lambda n: (rank.get(n, 99), n))


def plot_cold_start_cdf_and_bars(jsonl_by_driver: Dict[str, Path], out_path: Path, title_suffix: str) -> None:
    setup_style()
    drivers = sort_drivers(list(jsonl_by_driver.keys()))
    if not drivers:
        return

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.5, 5.0))

    # Left: Empirical CDF (log-x)
    stats_map: Dict[str, RunStats] = {}
    for drv in drivers:
        rows = [r for r in load_jsonl(jsonl_by_driver[drv]) if r.get("success")]
        vals = np.sort(np.array([r["phases"]["total_ns"] / 1e6 for r in rows]))
        y = np.arange(1, len(vals) + 1) / len(vals)
        ax1.plot(vals, y * 100.0, label=drv, color=DRIVER_COLORS.get(drv, "#334155"), linewidth=2.0)
        stats_map[drv] = analyze_jsonl(jsonl_by_driver[drv])

    ax1.axhline(50, color="#94a3b8", linestyle=":", linewidth=1.0)
    ax1.axhline(99, color="#ef4444", linestyle=":", linewidth=1.0)
    ax1.set_xscale("log")
    ax1.set_xlabel("End-to-End Cold-Start + Execution Latency (ms, log scale)")
    ax1.set_ylabel("Cumulative Percentage (%)")
    ax1.set_title(f"Latency Empirical CDF ({title_suffix})")
    ax1.legend(loc="lower right", fontsize=9)

    # Right: Grouped bar p50 vs p99 with bootstrap 95% CI whiskers
    x = np.arange(len(drivers))
    width = 0.36
    p50s = [stats_map[d].p50_ms for d in drivers]
    p99s = [stats_map[d].p99_ms for d in drivers]
    p50_err = [
        [max(0.0, stats_map[d].p50_ms - stats_map[d].p50_ci_lo) for d in drivers],
        [max(0.0, stats_map[d].p50_ci_hi - stats_map[d].p50_ms) for d in drivers],
    ]
    p99_err = [
        [max(0.0, stats_map[d].p99_ms - stats_map[d].p99_ci_lo) for d in drivers],
        [max(0.0, stats_map[d].p99_ci_hi - stats_map[d].p99_ms) for d in drivers],
    ]

    b1 = ax2.bar(x - width / 2, p50s, width, yerr=p50_err, capsize=3, label="p50 (median)", color="#2563eb", alpha=0.9)
    b2 = ax2.bar(x + width / 2, p99s, width, yerr=p99_err, capsize=3, label="p99 (tail)", color="#ef4444", alpha=0.88)

    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax2.text(bar.get_x() + bar.get_width() / 2, h * 1.02 + 1.0, f"{h:.1f}", ha="center", va="bottom", fontsize=8)

    ax2.set_xticks(x)
    ax2.set_xticklabels(drivers, rotation=18, ha="right")
    ax2.set_ylim(0, max(p99s) * 1.16 if p99s else 100)
    ax2.set_ylabel("Latency (ms)")
    ax2.set_title(f"p50 vs p99 Latency (95% CI — {title_suffix})", fontsize=11)
    ax2.legend()

    fig.tight_layout()
    fig.savefig(out_path, dpi=160)
    plt.close(fig)


def plot_phase_breakdown(stats_list: List[RunStats], out_path: Path) -> None:
    setup_style()
    if not stats_list:
        return
    stats_list = sorted(stats_list, key=lambda s: DRIVER_ORDER.index(s.driver) if s.driver in DRIVER_ORDER else 99)
    drivers = [s.driver for s in stats_list]
    x = np.arange(len(drivers))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.5, 4.8))
    phase_colors = {
        "prepare_cow": "#06b6d4",
        "spawn": "#6366f1",
        "exec": "#f59e0b",
        "teardown": "#ec4899",
    }

    for ax, suffix, attr_suffix in [(ax1, "Median (p50)", "p50_ms"), (ax2, "Tail (p99)", "p99_ms")]:
        bottom = np.zeros(len(drivers))
        for label, prefix in [
            ("Prepare / CoW", "prep"),
            ("Spawn / Restore", "spawn"),
            ("Runtime + Payload Exec", "exec"),
            ("Teardown / Umount", "teardown"),
        ]:
            vals = np.array([getattr(s, f"{prefix}_{attr_suffix}") for s in stats_list])
            key = {"Prepare / CoW": "prepare_cow", "Spawn / Restore": "spawn", "Runtime + Payload Exec": "exec", "Teardown / Umount": "teardown"}[label]
            ax.bar(x, vals, bottom=bottom, label=label, color=phase_colors[key], width=0.55)
            bottom += vals

        ax.set_xticks(x)
        ax.set_xticklabels(drivers, rotation=18, ha="right")
        ax.set_ylabel("Phase Duration (ms)")
        ax.set_title(f"Lifecycle Phase Attribution — {suffix}")
        ax.legend(fontsize=8.5)

    fig.tight_layout()
    fig.savefig(out_path, dpi=160)
    plt.close(fig)


def plot_concurrency_scaling(sweep_stats: List[RunStats], out_path: Path) -> None:
    setup_style()
    if not sweep_stats:
        return

    by_driver: Dict[str, List[RunStats]] = {}
    for s in sweep_stats:
        by_driver.setdefault(s.driver, []).append(s)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.5, 4.8))
    for drv in sort_drivers(list(by_driver.keys())):
        pts = sorted(by_driver[drv], key=lambda s: s.concurrency)
        cs = [p.concurrency for p in pts]
        p50s = [p.p50_ms for p in pts]
        p99s = [p.p99_ms for p in pts]
        rps = [p.throughput_rps for p in pts]
        col = DRIVER_COLORS.get(drv, "#334155")

        ax1.plot(cs, p50s, marker="o", linestyle="-", color=col, label=f"{drv} p50", linewidth=2.0)
        ax1.plot(cs, p99s, marker="^", linestyle="--", color=col, alpha=0.65, label=f"{drv} p99", linewidth=1.4)
        ax2.plot(cs, rps, marker="s", linestyle="-", color=col, label=drv, linewidth=2.2)

    ax1.set_xlabel("Parallel Sandbox Workers (Concurrency)")
    ax1.set_ylabel("Latency (ms)")
    ax1.set_title("Latency Divergence Under Concurrency Contention")
    ax1.legend(fontsize=8, ncol=2)

    ax2.set_xlabel("Parallel Sandbox Workers (Concurrency)")
    ax2.set_ylabel("Completed Sandboxes / sec (RPS)")
    ax2.set_title("Aggregate Throughput Scaling Across Runtimes")
    ax2.legend(fontsize=9)

    fig.tight_layout()
    fig.savefig(out_path, dpi=160)
    plt.close(fig)


def plot_memory_overhead(stats_list: List[RunStats], out_path: Path) -> None:
    setup_style()
    valid = [s for s in stats_list if s.rss_p50_mib > 0]
    if not valid:
        return
    valid = sorted(valid, key=lambda s: DRIVER_ORDER.index(s.driver) if s.driver in DRIVER_ORDER else 99)
    drivers = [s.driver for s in valid]
    x = np.arange(len(drivers))
    w = 0.25

    fig, ax = plt.subplots(figsize=(10.5, 4.8))
    b1 = ax.bar(x - w, [s.rss_p50_mib for s in valid], w, label="Peak RSS (p50, incl. shared)", color="#94a3b8")
    b2 = ax.bar(x, [s.pss_p50_mib for s in valid], w, label="Peak PSS (p50, CoW-adjusted)", color="#2563eb")
    b3 = ax.bar(x + w, [s.private_dirty_p50_mib for s in valid], w, label="Private Dirty (p50, unshared)", color="#ef4444")

    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            if h > 0:
                ax.text(bar.get_x() + bar.get_width() / 2, h + 1.0, f"{h:.1f}", ha="center", va="bottom", fontsize=8)

    ax.set_xticks(x)
    ax.set_xticklabels(drivers, rotation=15, ha="right")
    ax.set_ylabel("Memory Footprint per Sandbox (MiB)")
    ax.set_title("Memory Overhead Breakdown: RSS vs Proportional Set Size (PSS) vs Private Dirty")
    ax.legend()

    fig.tight_layout()
    fig.savefig(out_path, dpi=160)
    plt.close(fig)


def plot_syscall_bottlenecks(syscall_json: Path, out_path: Path) -> None:
    setup_style()
    if not syscall_json.exists():
        return
    data = json.loads(syscall_json.read_text(encoding="utf-8"))
    profiles = [p for p in data.get("profiles", []) if p.get("top_syscalls")]
    if not profiles:
        return

    fig, axes = plt.subplots(1, len(profiles), figsize=(5.0 * len(profiles), 4.6), sharey=False)
    if len(profiles) == 1:
        axes = [axes]

    for ax, prof in zip(axes, profiles):
        top = prof["top_syscalls"][:8][::-1]
        names = [e["syscall"] for e in top]
        pcts = [e["pct_time"] for e in top]
        col = DRIVER_COLORS.get(prof["driver"], "#2563eb")
        bars = ax.barh(names, pcts, color=col, alpha=0.88)
        for bar, entry in zip(bars, top):
            ax.text(
                bar.get_width() + 0.8,
                bar.get_y() + bar.get_height() / 2,
                f"{entry['pct_time']:.1f}% ({entry['calls']:,} calls)",
                va="center",
                fontsize=8,
            )
        ax.set_xlim(0, max(pcts) * 1.48 if pcts else 100)
        ax.set_xlabel("% of Kernel Syscall Time")
        ax.set_title(f"{prof['driver']} ({prof['total_calls']:,} syscalls)")

    fig.suptitle("Kernel Syscall Bottleneck Profile (strace -f -c -S time)", fontsize=12, fontweight="bold")
    fig.tight_layout()
    fig.savefig(out_path, dpi=160)
    plt.close(fig)


def generate_all_charts(raw_dir: Path, charts_dir: Path) -> List[Path]:
    charts_dir.mkdir(parents=True, exist_ok=True)
    generated: List[Path] = []

    # 1. Identify primary 1,000-run (or highest N) python suite per driver
    all_jsonls = sorted(raw_dir.glob("*.jsonl"))
    parsed: List[tuple[Path, RunStats]] = []
    for p in all_jsonls:
        try:
            parsed.append((p, analyze_jsonl(p)))
        except Exception:
            continue

    # Pick primary Python workload runs (largest total_runs per driver)
    primary_py: Dict[str, tuple[Path, RunStats]] = {}
    for p, s in parsed:
        if s.workload != "python":
            continue
        cur = primary_py.get(s.driver)
        if cur is None or s.total_runs > cur[1].total_runs or (
            s.total_runs == cur[1].total_runs and s.concurrency > cur[1].concurrency
        ):
            primary_py[s.driver] = (p, s)

    if primary_py:
        max_n = max(s.total_runs for _, s in primary_py.values())
        c_val = next(iter(primary_py.values()))[1].concurrency
        out1 = charts_dir / "01_cold_start_latency_cdf.png"
        plot_cold_start_cdf_and_bars(
            {d: pair[0] for d, pair in primary_py.items()},
            out1,
            f"python workload, n={max_n}, c={c_val}",
        )
        generated.append(out1)

        out2 = charts_dir / "02_phase_waterfall_breakdown.png"
        plot_phase_breakdown([pair[1] for pair in primary_py.values()], out2)
        generated.append(out2)

        out4 = charts_dir / "04_memory_overhead_pss_vs_rss.png"
        plot_memory_overhead([pair[1] for pair in primary_py.values()], out4)
        generated.append(out4)

    # 2. Concurrency scaling sweep (multiple concurrency points per driver)
    sweep = [s for _, s in parsed if s.workload == "python"]
    concurrencies = {s.concurrency for s in sweep}
    if len(concurrencies) >= 2:
        # Deduplicate (driver, concurrency) keeping the largest N for each point
        best_pt: Dict[tuple[str, int], RunStats] = {}
        for s in sweep:
            k = (s.driver, s.concurrency)
            if k not in best_pt or s.total_runs > best_pt[k].total_runs:
                best_pt[k] = s
        out3 = charts_dir / "03_concurrency_scaling.png"
        plot_concurrency_scaling(list(best_pt.values()), out3)
        generated.append(out3)

    # 3. Syscall bottlenecks
    sys_json = raw_dir / "syscall_traces.json"
    if sys_json.exists():
        out5 = charts_dir / "05_syscall_bottlenecks.png"
        plot_syscall_bottlenecks(sys_json, out5)
        generated.append(out5)

    # 4. Import-storm Gofer metadata amplification chart
    storm_stats: Dict[str, RunStats] = {}
    for _, s in parsed:
        if s.workload == "import-storm":
            cur = storm_stats.get(s.driver)
            if cur is None or s.total_runs > cur.total_runs:
                storm_stats[s.driver] = s
    if storm_stats:
        out6 = charts_dir / "06_import_storm_gofer_tax.png"
        plot_import_storm(list(storm_stats.values()), out6)
        generated.append(out6)

    # 5. Noisy-neighbor interference chart
    dos_json = raw_dir / "dos_noisy_neighbor.json"
    if dos_json.exists():
        out7 = charts_dir / "07_noisy_neighbor_interference.png"
        if plot_noisy_neighbor(dos_json, out7):
            generated.append(out7)

    # 6. v3 Warm-pool speedup & CoW mount-pool negative-result anatomy
    c4_stats: Dict[str, RunStats] = {}
    c16_cow: Dict[str, RunStats] = {}
    for _, s in parsed:
        if s.workload == "python" and s.concurrency == 4 and s.minflt_p50 > 0:
            cur = c4_stats.get(s.driver)
            if cur is None or s.total_runs >= cur.total_runs:
                c4_stats[s.driver] = s
        if s.workload == "python" and s.concurrency == 16 and s.driver in ("bwrap-seccomp-cow", "bwrap-seccomp-cow-pool"):
            cur = c16_cow.get(s.driver)
            if cur is None or s.total_runs >= cur.total_runs:
                c16_cow[s.driver] = s

    if c4_stats and "gvisor-warm-pool" in c4_stats:
        out8 = charts_dir / "08_warm_pool_and_cow_pool.png"
        plot_warm_pool_and_cow_pool(c4_stats, c16_cow, out8)
        generated.append(out8)

        out9 = charts_dir / "09_kernel_faults_ctx_switches.png"
        plot_kernel_counters(c4_stats, out9)
        generated.append(out9)

    return generated


def plot_warm_pool_and_cow_pool(
    c4_stats: Dict[str, RunStats],
    c16_cow: Dict[str, RunStats],
    out_path: Path,
) -> None:
    setup_style()
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.0, 5.2))

    # Left: Single-use gVisor warm pool vs cold gVisor, snapshot, bwrap-seccomp, native (c=4)
    focus = [d for d in ["gvisor-warm-pool", "native", "bwrap-seccomp", "gvisor-snapshot", "gvisor-systrap"] if d in c4_stats]
    x = np.arange(len(focus))
    w = 0.36
    p50s = [c4_stats[d].p50_ms for d in focus]
    p99s = [c4_stats[d].p99_ms for d in focus]
    b1 = ax1.bar(x - w / 2, p50s, w, label="p50 (median)", color="#10b981")
    b2 = ax1.bar(x + w / 2, p99s, w, label="p99 (tail)", color="#f59e0b")
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax1.text(bar.get_x() + bar.get_width() / 2, h + max(p99s) * 0.015, f"{h:.1f}ms", ha="center", va="bottom", fontsize=8.5)
    ax1.set_xticks(x)
    ax1.set_xticklabels(focus, rotation=16, ha="right")
    ax1.set_ylim(0, max(p99s) * 1.2)
    ax1.set_ylabel("End-to-End Latency (ms)")
    ax1.set_title("Single-Use gVisor Warm Pool vs Cold/Snapshot (c=4, 12/12 Isolation)")
    ax1.legend(loc="upper left")

    # Right: CoW mount-pool phase shift at c=16, n=1000 (namespace_sem contention finding)
    cow_order = [d for d in ["bwrap-seccomp-cow", "bwrap-seccomp-cow-pool"] if d in c16_cow]
    if len(cow_order) == 2:
        cx = np.arange(len(cow_order))
        labels = ["Inline CoW\n(bwrap-seccomp-cow)", "Async CoW Pool\n(bwrap-seccomp-cow-pool)"]
        prep = np.array([c16_cow[d].prep_p99_ms for d in cow_order])
        tear = np.array([c16_cow[d].teardown_p99_ms for d in cow_order])
        ex = np.array([c16_cow[d].exec_p99_ms for d in cow_order])

        ax2.bar(cx, prep, width=0.45, label="prepare_cow p99 (overlayfs mount)", color="#0284c7")
        ax2.bar(cx, tear, width=0.45, bottom=prep, label="teardown p99 (umount2 + rm)", color="#ef4444")
        ax2.bar(cx, ex, width=0.45, bottom=prep + tear, label="exec p99 (bwrap + python)", color="#64748b")
        for i, d in enumerate(cow_order):
            cow_sum = prep[i] + tear[i]
            tot = prep[i] + tear[i] + ex[i]
            ax2.text(
                i,
                tot + 12,
                f"CoW p99: {cow_sum:.3f}ms\nExec p99: {ex[i]:.1f}ms",
                ha="center",
                va="bottom",
                fontsize=8.5,
                fontweight="bold",
            )
        ax2.set_xticks(cx)
        ax2.set_xticklabels(labels)
        ax2.set_ylim(0, max(prep + tear + ex) * 1.24)
        ax2.set_ylabel("Phase p99 Latency (ms)")
        ax2.set_title("Async CoW Pool (c=16, n=1,000): VFS namespace_sem Shift")
        ax2.legend(loc="lower right", fontsize=8.5)
    else:
        ax2.text(0.5, 0.5, "c=16 CoW pool data unavailable", ha="center", va="center")
        ax2.axis("off")

    fig.tight_layout()
    fig.savefig(out_path, dpi=160)
    plt.close(fig)


def plot_kernel_counters(c4_stats: Dict[str, RunStats], out_path: Path) -> None:
    setup_style()
    drivers = sort_drivers(list(c4_stats.keys()))
    x = np.arange(len(drivers))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.0, 5.0))

    # Left: Minor page faults per sandbox run
    minflts = [c4_stats[d].minflt_p50 for d in drivers]
    colors = [DRIVER_COLORS.get(d, "#334155") for d in drivers]
    bars = ax1.bar(x, minflts, width=0.58, color=colors)
    for bar, v in zip(bars, minflts):
        ax1.text(bar.get_x() + bar.get_width() / 2, v + max(minflts) * 0.015, f"{v:,}", ha="center", va="bottom", fontsize=8.5)
    ax1.set_xticks(x)
    ax1.set_xticklabels(drivers, rotation=22, ha="right")
    ax1.set_ylim(0, max(minflts) * 1.18 if minflts else 100)
    ax1.set_ylabel("Median Minor Page Faults / Run")
    ax1.set_title("Host-Kernel Minor Page Faults per Sandbox Run (c=4)")

    # Right: Stacked voluntary + involuntary host context switches per sandbox run
    vcsw = np.array([c4_stats[d].voluntary_csw_p50 for d in drivers])
    ivcsw = np.array([c4_stats[d].involuntary_csw_p50 for d in drivers])
    ax2.bar(x, vcsw, width=0.58, label="Voluntary CSW (I/O / futex / Gofer IPC)", color="#2563eb")
    ax2.bar(x, ivcsw, width=0.58, bottom=vcsw, label="Involuntary CSW (scheduler preemption)", color="#ef4444")
    totals = vcsw + ivcsw
    for i, t in enumerate(totals):
        ax2.text(i, t + max(totals) * 0.015, f"{t:,}", ha="center", va="bottom", fontsize=8.5)
    ax2.set_xticks(x)
    ax2.set_xticklabels(drivers, rotation=22, ha="right")
    ax2.set_ylim(0, max(totals) * 1.18 if len(totals) else 100)
    ax2.set_ylabel("Median Host Context Switches / Run")
    ax2.set_title("Host-Kernel Scheduler Context Switches per Sandbox Run (c=4)")
    ax2.legend(loc="upper left", fontsize=8.5)

    fig.tight_layout()
    fig.savefig(out_path, dpi=160)
    plt.close(fig)


def plot_import_storm(stats_list: List[RunStats], out_path: Path) -> None:
    setup_style()
    stats_list = sorted(stats_list, key=lambda s: DRIVER_ORDER.index(s.driver) if s.driver in DRIVER_ORDER else 99)
    drivers = [s.driver for s in stats_list]
    x = np.arange(len(drivers))
    w = 0.36

    fig, ax = plt.subplots(figsize=(10.5, 4.6))
    p50s = [s.p50_ms for s in stats_list]
    p99s = [s.p99_ms for s in stats_list]
    b1 = ax.bar(x - w / 2, p50s, w, label="p50 (median)", color="#2563eb")
    b2 = ax.bar(x + w / 2, p99s, w, label="p99 (tail)", color="#ef4444")
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, h + max(p99s) * 0.015, f"{h:.0f}ms", ha="center", va="bottom", fontsize=8.5)
    ax.set_xticks(x)
    ax.set_xticklabels(drivers, rotation=15, ha="right")
    ax.set_ylim(0, max(p99s) * 1.18 if p99s else 100)
    ax.set_ylabel("End-to-End Latency (ms)")
    ax.set_title("Metadata Import Storm (numpy + scipy.linalg SVD): Host VFS vs gVisor Gofer Tax")
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_path, dpi=160)
    plt.close(fig)


def plot_noisy_neighbor(dos_json: Path, out_path: Path) -> bool:
    setup_style()
    data = json.loads(dos_json.read_text(encoding="utf-8"))
    nn = data.get("noisy_neighbor")
    if not nn:
        return False

    regimes = [
        "Clean Baseline\n(no neighbor)",
        "Noisy Neighbor\n(UNCAPPED)",
        "Noisy Neighbor\n(cgroup v2: 0.5 vCPU + 64MiB)",
    ]
    p50s = [nn["baseline_p50_ms"], nn["uncapped_noisy_p50_ms"], nn["capped_noisy_p50_ms"]]
    p99s = [nn["baseline_p99_ms"], nn["uncapped_noisy_p99_ms"], nn["capped_noisy_p99_ms"]]

    x = np.arange(len(regimes))
    w = 0.34
    fig, ax = plt.subplots(figsize=(9.5, 4.6))
    b1 = ax.bar(x - w / 2, p50s, w, label="Clean Tenant p50 (ms)", color="#2563eb")
    b2 = ax.bar(x + w / 2, p99s, w, label="Clean Tenant p99 (ms)", color="#ef4444")
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, h + max(p99s) * 0.018, f"{h:.1f}ms", ha="center", va="bottom", fontsize=8.5)
    ax.set_xticks(x)
    ax.set_xticklabels(regimes)
    ax.set_ylim(0, max(p99s) * 1.2)
    ax.set_ylabel("Clean Tenant Latency (ms)")
    ax.set_title(f"Noisy-Neighbor Tail-Latency Containment ({nn['driver']}, c={nn['concurrency']})")
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_path, dpi=160)
    plt.close(fig)
    return True


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Generate benchmark charts")
    ap.add_argument("--raw-dir", type=Path, default=Path("results/raw"))
    ap.add_argument("--charts-dir", type=Path, default=Path("results/charts"))
    args = ap.parse_args()

    out = generate_all_charts(args.raw_dir, args.charts_dir)
    for p in out:
        print(f"Generated chart -> {p}")
