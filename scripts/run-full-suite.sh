#!/usr/bin/env bash
# End-to-end 1,000-parallel-run benchmark, concurrency sweep, isolation matrix,
# strace syscall profiling, Perfetto trace export, and Python report generation.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT_DIR}"

BIN="${ROOT_DIR}/bin/sandbox-bench"
RAW_DIR="${ROOT_DIR}/results/raw"
CHARTS_DIR="${ROOT_DIR}/results/charts"
DOCS_DIR="${ROOT_DIR}/docs"

mkdir -p "${RAW_DIR}" "${CHARTS_DIR}" "${DOCS_DIR}"

echo "=== [1/6] Building Go benchmark harness ==="
go build -o "${BIN}" ./cmd/sandbox-bench
"${BIN}" check

echo ""
echo "=== [2/6] Running 1,000 parallel Python code-execution runs (concurrency=16) ==="
# Run as root so bwrap-cow uses direct syscall.Mount (zero sudo PAM overhead)
# and gvisor-snapshot reads exact Sentry/Gofer /proc/<pid>/smaps_rollup PSS.
sudo -E "${BIN}" bench \
  --drivers native,bwrap,bwrap-cow,gvisor-systrap,gvisor-snapshot \
  --workload python \
  --runs 1000 \
  --concurrency 16 \
  --warmup 5 \
  --sample-memory \
  --out-dir "${RAW_DIR}"

echo ""
echo "=== [3/6] Running pure boot overhead micro-workload (noop.sh, n=200, c=8) ==="
sudo -E "${BIN}" bench \
  --drivers native,bwrap,bwrap-cow,gvisor-systrap,gvisor-snapshot \
  --workload noop \
  --runs 200 \
  --concurrency 8 \
  --warmup 3 \
  --sample-memory=false \
  --out-dir "${RAW_DIR}"

echo ""
echo "=== [4/6] Running concurrency scaling sweep (c=1, 4, 8, 32; n=100 each) ==="
for C in 1 4 8 32; do
  sudo -E "${BIN}" bench \
    --drivers native,bwrap,bwrap-cow,gvisor-systrap,gvisor-snapshot \
    --workload python \
    --runs 100 \
    --concurrency "${C}" \
    --warmup 2 \
    --sample-memory=false \
    --out-dir "${RAW_DIR}"
done

echo ""
echo "=== [5/6] Running 12-vector active isolation matrix & syscall/Perfetto traces ==="
sudo -E "${BIN}" isolate --out "${RAW_DIR}/isolation_matrix.json"
"${BIN}" trace --syscalls --out-syscalls "${RAW_DIR}/syscall_traces.json"

for DRV in native bwrap bwrap-cow gvisor-systrap gvisor-snapshot; do
  JSONL="${RAW_DIR}/${DRV}_python_c16_n1000.jsonl"
  if [[ -f "${JSONL}" ]]; then
    "${BIN}" trace --from-jsonl "${JSONL}" --out-trace "${RAW_DIR}/perfetto_${DRV}_c16_n1000.json"
  fi
done

# Ensure generated files are owned by current user
sudo chown -R "$(id -u):$(id -g)" "${RAW_DIR}"

echo ""
echo "=== [6/6] Running Python statistical analysis, chart generation, and reports ==="
PYTHONPATH="${ROOT_DIR}/analysis" python3 "${ROOT_DIR}/analysis/analyze.py" --raw-dir "${RAW_DIR}" --out "${RAW_DIR}/analyzed_stats.json"
PYTHONPATH="${ROOT_DIR}/analysis" python3 "${ROOT_DIR}/analysis/report.py" --raw-dir "${RAW_DIR}" --charts-dir "${CHARTS_DIR}" --docs-dir "${DOCS_DIR}"

echo ""
echo "Full 1,000-run benchmark suite complete!"
