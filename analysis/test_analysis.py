#!/usr/bin/env python3
"""Unit tests for the Python statistical analysis and chart/report pipeline."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import numpy as np

from analyze import analyze_jsonl, bootstrap_percentile_ci, extract_top_stragglers
from charts import generate_all_charts
from report import build_benchmark_report, build_bottleneck_trace_report


def write_sample_jsonl(path: Path, driver: str, n: int = 40, base_ms: float = 20.0) -> None:
    lines = []
    for i in range(n):
        tot = (base_ms + (i % 10) * 0.5 + (25.0 if i == n - 1 else 0.0)) * 1e6
        row = {
            "run_id": f"r{i:05d}-w{i % 4:02d}",
            "driver": driver,
            "workload": "python",
            "worker_id": i % 4,
            "concurrency": 4,
            "success": True,
            "exit_code": 0,
            "phases": {
                "prepare_cow_ns": int(tot * 0.1),
                "spawn_ns": int(tot * 0.2),
                "exec_ns": int(tot * 0.6),
                "teardown_ns": int(tot * 0.1),
                "total_ns": int(tot),
                "start_offset_ns": int(i * 5_000_000),
            },
            "memory": {
                "peak_rss_kib": 20480,
                "peak_pss_kib": 10240,
                "private_dirty_kib": 4096,
                "shared_clean_kib": 16384,
            },
        }
        lines.append(json.dumps(row))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class TestAnalysisPipeline(unittest.TestCase):
    def test_bootstrap_ci_bounds(self) -> None:
        arr = np.linspace(10.0, 50.0, 200)
        lo, hi = bootstrap_percentile_ci(arr, 50, n_boot=200)
        self.assertLessEqual(lo, 30.0)
        self.assertGreaterEqual(hi, 30.0)

    def test_analyze_and_report_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = root / "raw"
            charts = root / "charts"
            docs = root / "docs"
            raw.mkdir()
            docs.mkdir()

            p1 = raw / "bwrap_python_c4_n40.jsonl"
            p2 = raw / "gvisor-systrap_python_c4_n40.jsonl"
            write_sample_jsonl(p1, "bwrap", n=40, base_ms=22.0)
            write_sample_jsonl(p2, "gvisor-systrap", n=40, base_ms=90.0)

            s1 = analyze_jsonl(p1)
            self.assertEqual(s1.success_runs, 40)
            self.assertEqual(s1.dominant_p99_phase, "exec")
            self.assertAlmostEqual(s1.cow_sharing_ratio, 0.5, places=2)

            stragglers = extract_top_stragglers(p1, limit=3)
            self.assertEqual(len(stragglers), 3)
            self.assertGreater(stragglers[0]["total_ms"], stragglers[1]["total_ms"])

            generated = generate_all_charts(raw, charts)
            self.assertGreaterEqual(len(generated), 3)
            for g in generated:
                self.assertTrue(g.exists() and g.stat().st_size > 1000)

            r1 = build_benchmark_report(raw, docs)
            r2 = build_bottleneck_trace_report(raw, docs)
            self.assertIn("bwrap", r1.read_text(encoding="utf-8"))
            self.assertIn("gvisor-systrap", r2.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
