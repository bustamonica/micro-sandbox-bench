BIN := bin/sandbox-bench

.PHONY: all build test check smoke bench-1000 isolate trace analyze clean

all: build

build:
	@mkdir -p bin
	go build -o $(BIN) ./cmd/sandbox-bench

test:
	go test -v -race ./...
	PYTHONPATH=analysis python3 -m unittest discover -s analysis -v

check: build
	./$(BIN) check

smoke: build
	./$(BIN) bench --drivers native,bwrap,bwrap-cow,gvisor-systrap --workload python --runs 20 --concurrency 4 --warmup 2 --out-dir results/raw

bench-1000: build
	./scripts/run-full-suite.sh

isolate: build
	./$(BIN) isolate --out results/raw/isolation_matrix.json

trace: build
	./$(BIN) trace --syscalls --out-syscalls results/raw/syscall_traces.json

analyze:
	PYTHONPATH=analysis python3 analysis/report.py --raw-dir results/raw --charts-dir results/charts --docs-dir docs

clean:
	rm -rf bin /tmp/micro-sandbox-bench
