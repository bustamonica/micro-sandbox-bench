package harness

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bustamonica/micro-sandbox-bench/pkg/metrics"
	"github.com/bustamonica/micro-sandbox-bench/pkg/sandbox"
)

// Config controls a single driver benchmark sweep.
type Config struct {
	DriverName   string
	WorkloadName string
	Command      []string
	BindFilesRO  map[string]string
	Env          []string
	TotalRuns    int
	Concurrency  int
	WarmupRuns   int
	Timeout      time.Duration
	SampleMemory bool
	OutJSONL     string
}

// PhaseBreakdownSummary reports median and p99 per lifecycle phase (ms).
type PhaseBreakdownSummary struct {
	PrepareCoWP50MS float64 `json:"prepare_cow_p50_ms"`
	PrepareCoWP99MS float64 `json:"prepare_cow_p99_ms"`
	SpawnP50MS      float64 `json:"spawn_p50_ms"`
	SpawnP99MS      float64 `json:"spawn_p99_ms"`
	ExecP50MS       float64 `json:"exec_p50_ms"`
	ExecP99MS       float64 `json:"exec_p99_ms"`
	TeardownP50MS   float64 `json:"teardown_p50_ms"`
	TeardownP99MS   float64 `json:"teardown_p99_ms"`
}

// MemorySummary reports median/p99 memory overhead across runs (KiB).
type MemorySummary struct {
	RSSP50KiB          float64 `json:"rss_p50_kib"`
	RSSP99KiB          float64 `json:"rss_p99_kib"`
	PSSP50KiB          float64 `json:"pss_p50_kib"`
	PSSP99KiB          float64 `json:"pss_p99_kib"`
	PrivateDirtyP50KiB float64 `json:"private_dirty_p50_kib"`
	SharedCleanP50KiB  float64 `json:"shared_clean_p50_kib"`
	SampledRuns        int     `json:"sampled_runs"`
}

// BenchmarkReport aggregates the full result of a driver sweep.
type BenchmarkReport struct {
	Driver      string                 `json:"driver"`
	Workload    string                 `json:"workload"`
	TotalRuns   int                    `json:"total_runs"`
	Concurrency int                    `json:"concurrency"`
	WarmupRuns  int                    `json:"warmup_runs"`
	Latency     metrics.LatencySummary `json:"latency"`
	Phases      PhaseBreakdownSummary  `json:"phases"`
	Memory      MemorySummary          `json:"memory"`
	RawJSONL    string                 `json:"raw_jsonl,omitempty"`
	StartedUTC  string                 `json:"started_utc"`
}

// Run executes warmup + TotalRuns across Concurrency parallel goroutines,
// streaming every per-run RunResult to OutJSONL and returning the aggregate report.
func Run(ctx context.Context, drv sandbox.Driver, cfg Config) (*BenchmarkReport, error) {
	if cfg.Concurrency < 1 {
		cfg.Concurrency = 1
	}
	if cfg.TotalRuns < 1 {
		cfg.TotalRuns = 1
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}

	if err := drv.Prepare(ctx); err != nil {
		return nil, fmt.Errorf("driver %s prepare: %w", drv.Name(), err)
	}
	defer func() {
		_ = drv.Cleanup()
	}()

	// Warmup phase (not recorded in benchmark distribution)
	for i := 0; i < cfg.WarmupRuns; i++ {
		_ = drv.RunOnce(ctx, sandbox.RunSpec{
			RunID:        fmt.Sprintf("warmup-%d", i),
			Command:      cfg.Command,
			Env:          cfg.Env,
			Timeout:      cfg.Timeout,
			SampleMemory: false,
			BindFilesRO:  cfg.BindFilesRO,
		})
	}

	var outFile *os.File
	var writer *bufio.Writer
	var writeMu sync.Mutex
	if cfg.OutJSONL != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.OutJSONL), 0o755); err != nil {
			return nil, fmt.Errorf("mkdir jsonl dir: %w", err)
		}
		f, err := os.Create(cfg.OutJSONL)
		if err != nil {
			return nil, fmt.Errorf("create jsonl: %w", err)
		}
		outFile = f
		writer = bufio.NewWriterSize(f, 256*1024)
		defer func() {
			_ = writer.Flush()
			_ = outFile.Close()
		}()
	}

	results := make([]sandbox.RunResult, cfg.TotalRuns)
	var nextIdx atomic.Int64
	epoch := time.Now()

	var wg sync.WaitGroup
	wg.Add(cfg.Concurrency)
	for w := 0; w < cfg.Concurrency; w++ {
		workerID := w
		go func() {
			defer wg.Done()
			for {
				idx := int(nextIdx.Add(1) - 1)
				if idx >= cfg.TotalRuns {
					return
				}
				if ctx.Err() != nil {
					return
				}

				startOffset := time.Since(epoch).Nanoseconds()
				spec := sandbox.RunSpec{
					RunID:        fmt.Sprintf("r%05d-w%02d", idx, workerID),
					Command:      cfg.Command,
					Env:          cfg.Env,
					Timeout:      cfg.Timeout,
					SampleMemory: cfg.SampleMemory,
					BindFilesRO:  cfg.BindFilesRO,
				}
				res := drv.RunOnce(ctx, spec)
				res.Workload = cfg.WorkloadName
				res.WorkerID = workerID
				res.Concurrency = cfg.Concurrency
				res.Phases.StartOffsetNS = startOffset
				// Truncate very large stdout/stderr in JSONL to keep files lean.
				if len(res.Stdout) > 512 {
					res.Stdout = res.Stdout[:512]
				}
				if len(res.Stderr) > 512 {
					res.Stderr = res.Stderr[:512]
				}
				results[idx] = res

				if writer != nil {
					line, err := json.Marshal(res)
					if err == nil {
						writeMu.Lock()
						_, _ = writer.Write(line)
						_ = writer.WriteByte('\n')
						writeMu.Unlock()
					}
				}
			}
		}()
	}

	wg.Wait()
	wallSec := time.Since(epoch).Seconds()

	return aggregate(drv.Name(), cfg, results, wallSec, epoch), nil
}

func aggregate(driver string, cfg Config, results []sandbox.RunResult, wallSec float64, epoch time.Time) *BenchmarkReport {
	var totalNS, prepNS, spawnNS, execNS, tearNS []int64
	var rssKiB, pssKiB, privKiB, sharedKiB []int64
	errCount := 0

	for _, r := range results {
		if !r.Success {
			errCount++
			continue
		}
		totalNS = append(totalNS, r.Phases.TotalNS)
		prepNS = append(prepNS, r.Phases.PrepareCoWNS)
		spawnNS = append(spawnNS, r.Phases.SpawnNS)
		execNS = append(execNS, r.Phases.ExecNS)
		tearNS = append(tearNS, r.Phases.TeardownNS)

		if r.Memory.PeakRSSKiB > 0 {
			rssKiB = append(rssKiB, r.Memory.PeakRSSKiB*1_000_000) // reuse ns->ms helper as KiB
		}
		if r.Memory.PeakPSSKiB > 0 {
			pssKiB = append(pssKiB, r.Memory.PeakPSSKiB*1_000_000)
			privKiB = append(privKiB, r.Memory.PrivateDirtyKiB*1_000_000)
			sharedKiB = append(sharedKiB, r.Memory.SharedCleanKiB*1_000_000)
		}
	}

	lat := metrics.ComputeLatencySummary(totalNS, errCount, wallSec)
	pPrep := metrics.ComputeLatencySummary(prepNS, 0, wallSec)
	pSpawn := metrics.ComputeLatencySummary(spawnNS, 0, wallSec)
	pExec := metrics.ComputeLatencySummary(execNS, 0, wallSec)
	pTear := metrics.ComputeLatencySummary(tearNS, 0, wallSec)

	rssStat := metrics.ComputeLatencySummary(rssKiB, 0, wallSec)
	pssStat := metrics.ComputeLatencySummary(pssKiB, 0, wallSec)
	privStat := metrics.ComputeLatencySummary(privKiB, 0, wallSec)
	sharedStat := metrics.ComputeLatencySummary(sharedKiB, 0, wallSec)

	return &BenchmarkReport{
		Driver:      driver,
		Workload:    cfg.WorkloadName,
		TotalRuns:   cfg.TotalRuns,
		Concurrency: cfg.Concurrency,
		WarmupRuns:  cfg.WarmupRuns,
		Latency:     lat,
		Phases: PhaseBreakdownSummary{
			PrepareCoWP50MS: pPrep.P50MS,
			PrepareCoWP99MS: pPrep.P99MS,
			SpawnP50MS:      pSpawn.P50MS,
			SpawnP99MS:      pSpawn.P99MS,
			ExecP50MS:       pExec.P50MS,
			ExecP99MS:       pExec.P99MS,
			TeardownP50MS:   pTear.P50MS,
			TeardownP99MS:   pTear.P99MS,
		},
		Memory: MemorySummary{
			RSSP50KiB:          rssStat.P50MS,
			RSSP99KiB:          rssStat.P99MS,
			PSSP50KiB:          pssStat.P50MS,
			PSSP99KiB:          pssStat.P99MS,
			PrivateDirtyP50KiB: privStat.P50MS,
			SharedCleanP50KiB:  sharedStat.P50MS,
			SampledRuns:        len(pssKiB),
		},
		RawJSONL:   cfg.OutJSONL,
		StartedUTC: epoch.UTC().Format(time.RFC3339),
	}
}
