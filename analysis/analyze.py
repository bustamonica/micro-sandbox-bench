#!/usr/bin/env python3
"""Statistical analysis engine for micro-sandbox-bench raw JSONL and trace logs."""

from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np


@dataclass
class RunStats:
    driver: str
    workload: str
    concurrency: int
    total_runs: int
    success_runs: int
    error_runs: int
    wall_time_sec: float
    throughput_rps: float
    p50_ms: float
    p50_ci_lo: float
    p50_ci_hi: float
    p90_ms: float
    p95_ms: float
    p99_ms: float
    p99_ci_lo: float
    p99_ci_hi: float
    p999_ms: float
    max_ms: float
    mean_ms: float
    stddev_ms: float
    tail_ratio_p99_p50: float
    # Phase medians & p99s (ms)
    prep_p50_ms: float
    prep_p99_ms: float
    spawn_p50_ms: float
    spawn_p99_ms: float
    exec_p50_ms: float
    exec_p99_ms: float
    teardown_p50_ms: float
    teardown_p99_ms: float
    # Memory overhead (MiB)
    rss_p50_mib: float
    rss_p99_mib: float
    pss_p50_mib: float
    pss_p99_mib: float
    private_dirty_p50_mib: float
    shared_clean_p50_mib: float
    cow_sharing_ratio: float
    # Host-kernel VM & scheduler counters (per sandbox run, median)
    minflt_p50: int
    majflt_p50: int
    voluntary_csw_p50: int
    involuntary_csw_p50: int
    # Bottleneck / straggler telemetry
    p99_threshold_ms: float
    straggler_count: int
    dominant_p99_phase: str


def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    return rows


def bootstrap_percentile_ci(
    values: np.ndarray,
    q: float,
    n_boot: int = 400,
    seed: int = 42,
) -> Tuple[float, float]:
    """Compute non-parametric 95% bootstrap confidence interval for percentile q."""
    if len(values) < 2:
        v = float(values[0]) if len(values) == 1 else 0.0
        return v, v
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(values), size=(n_boot, len(values)))
    samples = values[idx]
    boots = np.percentile(samples, q, axis=1)
    lo, hi = np.percentile(boots, [2.5, 97.5])
    return float(lo), float(hi)


def analyze_jsonl(path: Path) -> RunStats:
    rows = load_jsonl(path)
    if not rows:
        raise ValueError(f"Empty JSONL file: {path}")

    driver = rows[0].get("driver", path.stem)
    workload = rows[0].get("workload", "unknown")
    concurrency = int(rows[0].get("concurrency", 1))

    ok = [r for r in rows if r.get("success")]
    errs = len(rows) - len(ok)

    if not ok:
        raise ValueError(f"No successful runs in {path}")

    total_ms = np.array([r["phases"]["total_ns"] / 1e6 for r in ok], dtype=np.float64)
    prep_ms = np.array([r["phases"]["prepare_cow_ns"] / 1e6 for r in ok], dtype=np.float64)
    spawn_ms = np.array([r["phases"]["spawn_ns"] / 1e6 for r in ok], dtype=np.float64)
    exec_ms = np.array([r["phases"]["exec_ns"] / 1e6 for r in ok], dtype=np.float64)
    tear_ms = np.array([r["phases"]["teardown_ns"] / 1e6 for r in ok], dtype=np.float64)

    # Reconstruct wall time from earliest start_offset to latest end
    ends_ns = [
        r["phases"].get("start_offset_ns", 0) + r["phases"]["total_ns"] for r in ok
    ]
    starts_ns = [r["phases"].get("start_offset_ns", 0) for r in ok]
    wall_sec = max((max(ends_ns) - min(starts_ns)) / 1e9, 1e-6)

    p50 = float(np.percentile(total_ms, 50))
    p90 = float(np.percentile(total_ms, 90))
    p95 = float(np.percentile(total_ms, 95))
    p99 = float(np.percentile(total_ms, 99))
    p999 = float(np.percentile(total_ms, 99.9))

    p50_lo, p50_hi = bootstrap_percentile_ci(total_ms, 50)
    p99_lo, p99_hi = bootstrap_percentile_ci(total_ms, 99)

    rss_mib = np.array(
        [r["memory"]["peak_rss_kib"] / 1024.0 for r in ok if r["memory"]["peak_rss_kib"] > 0],
        dtype=np.float64,
    )
    pss_mib = np.array(
        [r["memory"]["peak_pss_kib"] / 1024.0 for r in ok if r["memory"]["peak_pss_kib"] > 0],
        dtype=np.float64,
    )
    priv_mib = np.array(
        [
            r["memory"]["private_dirty_kib"] / 1024.0
            for r in ok
            if r["memory"]["peak_pss_kib"] > 0
        ],
        dtype=np.float64,
    )
    shared_mib = np.array(
        [
            r["memory"]["shared_clean_kib"] / 1024.0
            for r in ok
            if r["memory"]["peak_pss_kib"] > 0
        ],
        dtype=np.float64,
    )

    rss_p50 = float(np.percentile(rss_mib, 50)) if len(rss_mib) else 0.0
    rss_p99 = float(np.percentile(rss_mib, 99)) if len(rss_mib) else 0.0
    pss_p50 = float(np.percentile(pss_mib, 50)) if len(pss_mib) else 0.0
    pss_p99 = float(np.percentile(pss_mib, 99)) if len(pss_mib) else 0.0
    priv_p50 = float(np.percentile(priv_mib, 50)) if len(priv_mib) else 0.0
    shared_p50 = float(np.percentile(shared_mib, 50)) if len(shared_mib) else 0.0

    # Sharing efficiency: how much RSS is deduplicated via CoW/shared pages
    sharing_ratio = max(0.0, 1.0 - (pss_p50 / rss_p50)) if rss_p50 > 0 and pss_p50 > 0 else 0.0

    minflts = np.array([r["memory"].get("minor_page_faults", 0) for r in ok], dtype=np.int64)
    majflts = np.array([r["memory"].get("major_page_faults", 0) for r in ok], dtype=np.int64)
    vcsws = np.array([r["memory"].get("voluntary_csw", 0) for r in ok], dtype=np.int64)
    ivcsws = np.array([r["memory"].get("involuntary_csw", 0) for r in ok], dtype=np.int64)

    # Identify dominant bottleneck phase among p99 tail stragglers (>= p95)
    tail_mask = total_ms >= p95
    tail_means = {
        "prepare_cow": float(np.mean(prep_ms[tail_mask])) if np.any(tail_mask) else 0.0,
        "spawn": float(np.mean(spawn_ms[tail_mask])) if np.any(tail_mask) else 0.0,
        "exec": float(np.mean(exec_ms[tail_mask])) if np.any(tail_mask) else 0.0,
        "teardown": float(np.mean(tear_ms[tail_mask])) if np.any(tail_mask) else 0.0,
    }
    dominant_phase = max(tail_means, key=tail_means.get)

    return RunStats(
        driver=driver,
        workload=workload,
        concurrency=concurrency,
        total_runs=len(rows),
        success_runs=len(ok),
        error_runs=errs,
        wall_time_sec=round(wall_sec, 3),
        throughput_rps=round(len(ok) / wall_sec, 2),
        p50_ms=round(p50, 3),
        p50_ci_lo=round(p50_lo, 3),
        p50_ci_hi=round(p50_hi, 3),
        p90_ms=round(p90, 3),
        p95_ms=round(p95, 3),
        p99_ms=round(p99, 3),
        p99_ci_lo=round(p99_lo, 3),
        p99_ci_hi=round(p99_hi, 3),
        p999_ms=round(p999, 3),
        max_ms=round(float(np.max(total_ms)), 3),
        mean_ms=round(float(np.mean(total_ms)), 3),
        stddev_ms=round(float(np.std(total_ms)), 3),
        tail_ratio_p99_p50=round(p99 / p50, 2) if p50 > 0 else 0.0,
        prep_p50_ms=round(float(np.percentile(prep_ms, 50)), 3),
        prep_p99_ms=round(float(np.percentile(prep_ms, 99)), 3),
        spawn_p50_ms=round(float(np.percentile(spawn_ms, 50)), 3),
        spawn_p99_ms=round(float(np.percentile(spawn_ms, 99)), 3),
        exec_p50_ms=round(float(np.percentile(exec_ms, 50)), 3),
        exec_p99_ms=round(float(np.percentile(exec_ms, 99)), 3),
        teardown_p50_ms=round(float(np.percentile(tear_ms, 50)), 3),
        teardown_p99_ms=round(float(np.percentile(tear_ms, 99)), 3),
        rss_p50_mib=round(rss_p50, 2),
        rss_p99_mib=round(rss_p99, 2),
        pss_p50_mib=round(pss_p50, 2),
        pss_p99_mib=round(pss_p99, 2),
        private_dirty_p50_mib=round(priv_p50, 2),
        shared_clean_p50_mib=round(shared_p50, 2),
        cow_sharing_ratio=round(sharing_ratio, 3),
        minflt_p50=int(np.percentile(minflts, 50)) if len(minflts) else 0,
        majflt_p50=int(np.percentile(majflts, 50)) if len(majflts) else 0,
        voluntary_csw_p50=int(np.percentile(vcsws, 50)) if len(vcsws) else 0,
        involuntary_csw_p50=int(np.percentile(ivcsws, 50)) if len(ivcsws) else 0,
        p99_threshold_ms=round(p99, 3),
        straggler_count=int(np.sum(total_ms >= p99)),
        dominant_p99_phase=dominant_phase,
    )


def extract_top_stragglers(path: Path, limit: int = 5) -> List[Dict[str, Any]]:
    """Return the slowest N runs from a JSONL file with full phase attribution."""
    rows = [r for r in load_jsonl(path) if r.get("success")]
    rows.sort(key=lambda r: r["phases"]["total_ns"], reverse=True)
    out = []
    for r in rows[:limit]:
        p = r["phases"]
        out.append(
            {
                "run_id": r["run_id"],
                "worker_id": r["worker_id"],
                "offset_s": round(p.get("start_offset_ns", 0) / 1e9, 3),
                "total_ms": round(p["total_ns"] / 1e6, 2),
                "prepare_cow_ms": round(p["prepare_cow_ns"] / 1e6, 2),
                "spawn_ms": round(p["spawn_ns"] / 1e6, 2),
                "exec_ms": round(p["exec_ns"] / 1e6, 2),
                "teardown_ms": round(p["teardown_ns"] / 1e6, 2),
                "pss_mib": round(r["memory"]["peak_pss_kib"] / 1024.0, 2),
            }
        )
    return out


def discover_jsonl_files(raw_dir: Path) -> List[Path]:
    return sorted(raw_dir.glob("*.jsonl"))


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Analyze micro-sandbox-bench raw JSONL logs")
    ap.add_argument("--raw-dir", type=Path, default=Path("results/raw"))
    ap.add_argument("--out", type=Path, default=Path("results/raw/analyzed_stats.json"))
    args = ap.parse_args()

    stats = []
    for p in discover_jsonl_files(args.raw_dir):
        try:
            stats.append(asdict(analyze_jsonl(p)))
        except Exception as exc:
            print(f"[warn] skipping {p.name}: {exc}")

    args.out.write_text(json.dumps({"runs": stats}, indent=2), encoding="utf-8")
    print(f"Analyzed {len(stats)} benchmark files -> {args.out}")
