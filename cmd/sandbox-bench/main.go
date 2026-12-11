package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/bustamonica/micro-sandbox-bench/pkg/harness"
	"github.com/bustamonica/micro-sandbox-bench/pkg/isolation"
	"github.com/bustamonica/micro-sandbox-bench/pkg/sandbox"
	"github.com/bustamonica/micro-sandbox-bench/pkg/trace"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	sub := os.Args[1]
	switch sub {
	case "check":
		runCheck(os.Args[2:])
	case "bench":
		runBench(os.Args[2:])
	case "isolate":
		runIsolate(os.Args[2:])
	case "dos":
		runDoS(os.Args[2:])
	case "net-audit":
		runNetAudit(os.Args[2:])
	case "trace":
		runTrace(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", sub)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `sandbox-bench — Micro-Sandbox Cold-Start, Memory & Isolation Benchmark Harness

Usage:
  sandbox-bench check   [--work-dir DIR]
  sandbox-bench bench   [--drivers native,bwrap,bwrap-seccomp,bwrap-cow,bwrap-seccomp-cow,gvisor-systrap,gvisor-snapshot]
                        [--workload python|noop|import-storm] [--runs 1000] [--concurrency 16]
                        [--warmup 5] [--sample-memory] [--out-dir results/raw]
  sandbox-bench isolate [--drivers ...] [--probe-script workloads/escape_probes.py]
                        [--out results/raw/isolation_matrix.json]
  sandbox-bench dos     [--workload-script workloads/python_compute.py]
                        [--out results/raw/dos_noisy_neighbor.json]
  sandbox-bench net-audit [--out results/raw/net_ssrf_audit.json]
  sandbox-bench trace   [--from-jsonl FILE --out-trace FILE]
                        [--syscalls --out-syscalls results/raw/syscall_traces.json]
`)
}

func runCheck(args []string) {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	workDir := fs.String("work-dir", "/tmp/micro-sandbox-bench", "temporary workspace directory")
	asJSON := fs.Bool("json", false, "output capabilities as JSON")
	_ = fs.Parse(args)

	reg := sandbox.NewDefaultRegistry(*workDir)
	caps := make([]sandbox.Capabilities, 0, len(reg.All()))
	for _, d := range reg.All() {
		caps = append(caps, d.Capabilities())
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"cpus":         runtime.NumCPU(),
			"go_version":   runtime.Version(),
			"capabilities": caps,
		})
		return
	}

	fmt.Printf("Host: %d CPUs | %s | OS=%s/%s\n\n", runtime.NumCPU(), runtime.Version(), runtime.GOOS, runtime.GOARCH)
	fmt.Printf("%-22s %-10s %-24s %s\n", "DRIVER", "STATUS", "VERSION", "ISOLATION TIER / NOTES")
	fmt.Println(strings.Repeat("-", 96))
	for _, c := range caps {
		status := "READY"
		note := string(c.IsolationTier)
		if !c.Available {
			status = "UNAVAIL"
			note = c.Reason
		}
		ver := c.BinaryVersion
		if len(ver) > 22 {
			ver = ver[:22]
		}
		fmt.Printf("%-22s %-10s %-24s %s\n", c.Name, status, ver, note)
	}
}

func runBench(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	driverList := fs.String("drivers", "native,bwrap,bwrap-cow,gvisor-systrap", "comma-separated sandbox drivers")
	workload := fs.String("workload", "python", "workload preset: python | noop")
	runs := fs.Int("runs", 100, "total executions per driver")
	concurrency := fs.Int("concurrency", 8, "number of parallel sandbox workers")
	warmup := fs.Int("warmup", 3, "warmup executions before measurement")
	sampleMem := fs.Bool("sample-memory", true, "sample process-tree RSS/PSS via /proc/<pid>/smaps_rollup")
	timeout := fs.Duration("timeout", 30*time.Second, "per-sandbox execution timeout")
	workDir := fs.String("work-dir", "/tmp/micro-sandbox-bench", "temporary sandbox scratch directory")
	outDir := fs.String("out-dir", "results/raw", "directory for raw JSONL and summary JSON")
	workloadDir := fs.String("workload-dir", "workloads", "directory containing workload scripts")
	_ = fs.Parse(args)

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fatal(err)
	}

	reg := sandbox.NewDefaultRegistry(*workDir)
	selected := splitCSV(*driverList)

	var reports []*harness.BenchmarkReport
	ctx := context.Background()

	fmt.Printf("Running benchmark: workload=%s runs=%d concurrency=%d warmup=%d\n\n", *workload, *runs, *concurrency, *warmup)

	for _, name := range selected {
		drv, err := reg.Get(name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[skip] %v\n", err)
			continue
		}
		caps := drv.Capabilities()
		if !caps.Available {
			fmt.Fprintf(os.Stderr, "[skip] %-20s unavailable: %s\n", name, caps.Reason)
			continue
		}

		cmd, binds, err := buildWorkloadSpec(*workload, *workloadDir, name)
		if err != nil {
			fatal(err)
		}

		jsonlPath := filepath.Join(*outDir, fmt.Sprintf("%s_%s_c%d_n%d.jsonl", name, *workload, *concurrency, *runs))
		fmt.Printf("[run ] %-20s c=%-3d n=%-4d -> %s\n", name, *concurrency, *runs, jsonlPath)

		rep, err := harness.Run(ctx, drv, harness.Config{
			DriverName:   name,
			WorkloadName: *workload,
			Command:      cmd,
			BindFilesRO:  binds,
			TotalRuns:    *runs,
			Concurrency:  *concurrency,
			WarmupRuns:   *warmup,
			Timeout:      *timeout,
			SampleMemory: *sampleMem,
			OutJSONL:     jsonlPath,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "[err ] %-20s %v\n", name, err)
			continue
		}

		reports = append(reports, rep)
		fmt.Printf("       ok=%d/%d | p50=%.2fms p95=%.2fms p99=%.2fms max=%.2fms | rps=%.1f | pss_p50=%.1fMiB rss_p50=%.1fMiB\n",
			rep.Latency.SuccessCount, rep.Latency.Count,
			rep.Latency.P50MS, rep.Latency.P95MS, rep.Latency.P99MS, rep.Latency.MaxMS,
			rep.Latency.ThroughputRPS,
			rep.Memory.PSSP50KiB/1024.0, rep.Memory.RSSP50KiB/1024.0,
		)
	}

	summaryPath := filepath.Join(*outDir, fmt.Sprintf("summary_%s_c%d_n%d.json", *workload, *concurrency, *runs))
	data, err := json.MarshalIndent(map[string]any{
		"generated_utc": time.Now().UTC().Format(time.RFC3339),
		"cpus":          runtime.NumCPU(),
		"workload":      *workload,
		"runs":          *runs,
		"concurrency":   *concurrency,
		"reports":       reports,
	}, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(summaryPath, data, 0o644); err != nil {
		fatal(err)
	}
	fmt.Printf("\nWrote summary -> %s\n", summaryPath)
}

func runIsolate(args []string) {
	fs := flag.NewFlagSet("isolate", flag.ExitOnError)
	driverList := fs.String("drivers", "native,bwrap,bwrap-seccomp,bwrap-cow,bwrap-seccomp-cow,gvisor-systrap,gvisor-snapshot,firecracker-cold,firecracker-snapshot", "comma-separated drivers to audit")
	probeScript := fs.String("probe-script", "workloads/escape_probes.py", "path to adversarial escape probe script")
	workDir := fs.String("work-dir", "/tmp/micro-sandbox-bench", "temporary workspace directory")
	outPath := fs.String("out", "results/raw/isolation_matrix.json", "output JSON path")
	_ = fs.Parse(args)

	reg := sandbox.NewDefaultRegistry(*workDir)
	var drivers []sandbox.Driver
	for _, name := range splitCSV(*driverList) {
		d, err := reg.Get(name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[warn] %v\n", err)
			continue
		}
		drivers = append(drivers, d)
	}

	report, err := isolation.RunSuite(context.Background(), drivers, *probeScript)
	if err != nil {
		fatal(err)
	}

	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		fatal(err)
	}
	data, _ := json.MarshalIndent(report, "", "  ")
	if err := os.WriteFile(*outPath, data, 0o644); err != nil {
		fatal(err)
	}

	fmt.Printf("Isolation Matrix Audit (Host Kernel: %s)\n\n", report.HostKernel)
	for _, a := range report.Audits {
		if !a.Available {
			fmt.Printf("  %-22s SKIPPED (%s)\n", a.Driver, a.SkipReason)
			continue
		}
		if a.Error != "" {
			fmt.Printf("  %-22s ERROR (%s)\n", a.Driver, a.Error)
			continue
		}
		fmt.Printf("  %-22s %2d/%2d isolated (%.1f%%)\n", a.Driver, a.Passed, a.Total, a.ScorePct)
	}
	fmt.Printf("\nWrote isolation audit -> %s\n", *outPath)
}

func runDoS(args []string) {
	fs := flag.NewFlagSet("dos", flag.ExitOnError)
	workloadScript := fs.String("workload-script", "workloads/python_compute.py", "clean-tenant workload script for noisy-neighbor benchmark")
	workDir := fs.String("work-dir", "/tmp/micro-sandbox-bench", "temporary workspace directory")
	outPath := fs.String("out", "results/raw/dos_noisy_neighbor.json", "output JSON path")
	_ = fs.Parse(args)

	report, err := isolation.RunDoSSuite(context.Background(), *workloadScript, *workDir)
	if err != nil {
		fatal(err)
	}

	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		fatal(err)
	}
	data, _ := json.MarshalIndent(report, "", "  ")
	if err := os.WriteFile(*outPath, data, 0o644); err != nil {
		fatal(err)
	}

	fmt.Printf("Cgroup v2 DoS & Noisy-Neighbor Isolation Suite (Kernel: %s)\n\n", report.HostKernel)
	for _, p := range report.Probes {
		status := "CONTAINED"
		if !p.Contained {
			status = "ESCAPED"
		}
		fmt.Printf("  %-26s %-10s (%.1fms) — %s\n", p.Name, status, p.DurationMS, p.Detail)
	}
	if nn := report.NoisyNeighbor; nn != nil {
		fmt.Printf("\nNoisy-Neighbor Interference (%s, c=%d, n=%d/regime):\n", nn.Driver, nn.Concurrency, nn.RunsPerRegime)
		fmt.Printf("  Baseline (clean):          p50=%.2fms  p99=%.2fms\n", nn.BaselineP50MS, nn.BaselineP99MS)
		fmt.Printf("  Noisy neighbor (uncapped): p50=%.2fms  p99=%.2fms  (%.2fx p99 inflation)\n", nn.UncappedNoisyP50MS, nn.UncappedNoisyP99MS, nn.UncappedP99Inflation)
		fmt.Printf("  Noisy neighbor (cgroup v2):p50=%.2fms  p99=%.2fms  (%.2fx p99 inflation | throttled=%d periods)\n",
			nn.CappedNoisyP50MS, nn.CappedNoisyP99MS, nn.CappedP99Inflation, nn.NoisyCgroupStats.CPUThrottledNr)
	}
	fmt.Printf("\nWrote DoS report -> %s\n", *outPath)
}

func runNetAudit(args []string) {
	fs := flag.NewFlagSet("net-audit", flag.ExitOnError)
	workDir := fs.String("work-dir", "/tmp/micro-sandbox-bench", "temporary workspace directory")
	outPath := fs.String("out", "results/raw/net_ssrf_audit.json", "output JSON path")
	_ = fs.Parse(args)

	report, err := isolation.RunNetAudit(context.Background(), *workDir)
	if err != nil {
		fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		fatal(err)
	}
	data, _ := json.MarshalIndent(report, "", "  ")
	if err := os.WriteFile(*outPath, data, 0o644); err != nil {
		fatal(err)
	}

	fmt.Printf("UDS Egress Proxy & SSRF Containment Audit (%s)\n\n", report.Driver)
	for _, c := range report.Checks {
		status := "PASS"
		if !c.Passed {
			status = "FAIL"
		}
		fmt.Printf("  %-36s %-6s (%.2fms) — %s\n", c.Name, status, c.LatencyMS, c.Detail)
	}
	fmt.Printf("\nScore: %d/%d (%.1f%%) -> %s\n", report.Passed, report.Total, report.ScorePct, *outPath)
}

func runTrace(args []string) {
	fs := flag.NewFlagSet("trace", flag.ExitOnError)
	fromJSONL := fs.String("from-jsonl", "", "convert benchmark JSONL into Perfetto Chrome Trace JSON")
	outTrace := fs.String("out-trace", "results/raw/perfetto_trace.json", "output Chrome Trace JSON path")
	profileSyscalls := fs.Bool("syscalls", false, "run strace -f -c syscall bottleneck profiling across runtimes")
	outSyscalls := fs.String("out-syscalls", "results/raw/syscall_traces.json", "output syscall profile JSON path")
	workloadDir := fs.String("workload-dir", "workloads", "path to workloads directory")
	_ = fs.Parse(args)

	if *fromJSONL != "" {
		count, err := trace.ExportPerfettoTrace(*fromJSONL, *outTrace)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("Exported %d trace spans -> %s\n", count, *outTrace)
	}

	if *profileSyscalls {
		ctx := context.Background()
		pyScript, err := filepath.Abs(filepath.Join(*workloadDir, "python_compute.py"))
		if err != nil {
			fatal(err)
		}

		profiles := []trace.SyscallProfile{
			trace.ProfileSyscalls(ctx, "native", []string{"/usr/bin/python3", pyScript}),
			trace.ProfileSyscalls(ctx, "bwrap", []string{
				"bwrap", "--unshare-all", "--hostname", "sbx-trace", "--die-with-parent",
				"--cap-drop", "ALL", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
				"--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib", "--ro-bind", "/lib64", "/lib64",
				"--ro-bind", "/bin", "/bin", "--ro-bind", pyScript, "/tmp/w.py",
				"--", "/usr/bin/python3", "/tmp/w.py",
			}),
			trace.ProfileSyscalls(ctx, "gvisor-systrap", []string{
				"runsc", "--rootless", "--platform=systrap", "--network=none", "--overlay2=all:self",
				"do", "/usr/bin/python3", pyScript,
			}),
		}

		if err := os.MkdirAll(filepath.Dir(*outSyscalls), 0o755); err != nil {
			fatal(err)
		}
		data, _ := json.MarshalIndent(map[string]any{
			"generated_utc": time.Now().UTC().Format(time.RFC3339),
			"profiles":      profiles,
		}, "", "  ")
		if err := os.WriteFile(*outSyscalls, data, 0o644); err != nil {
			fatal(err)
		}
		for _, p := range profiles {
			top := ""
			if len(p.TopSyscalls) > 0 {
				top = fmt.Sprintf("top=%s(%.1f%%)", p.TopSyscalls[0].Syscall, p.TopSyscalls[0].PctTime)
			}
			fmt.Printf("  %-18s wall=%.1fms total_syscalls=%d %s\n", p.Driver, p.WallMS, p.TotalCalls, top)
		}
		fmt.Printf("\nWrote syscall bottleneck profiles -> %s\n", *outSyscalls)
	}
}

func buildWorkloadSpec(preset, workloadDir, driverName string) ([]string, map[string]string, error) {
	switch preset {
	case "noop":
		p, err := filepath.Abs(filepath.Join(workloadDir, "noop.sh"))
		if err != nil {
			return nil, nil, err
		}
		if driverName == "native" {
			return []string{"/bin/sh", p}, nil, nil
		}
		if driverName == "gvisor-snapshot" {
			return []string{"/bin/sh", "-c", `printf '{"ok":true,"pid":%d}\n' "$$"`}, nil, nil
		}
		return []string{"/bin/sh", "/workspace/noop.sh"}, map[string]string{p: "/workspace/noop.sh"}, nil

	case "python":
		p, err := filepath.Abs(filepath.Join(workloadDir, "python_compute.py"))
		if err != nil {
			return nil, nil, err
		}
		if driverName == "native" {
			return []string{"/usr/bin/python3", p}, nil, nil
		}
		if driverName == "gvisor-snapshot" {
			code, err := os.ReadFile(p)
			if err != nil {
				return nil, nil, err
			}
			return []string{"/usr/bin/python3", "-c", string(code)}, nil, nil
		}
		return []string{"/usr/bin/python3", "/workspace/python_compute.py"}, map[string]string{p: "/workspace/python_compute.py"}, nil

	case "import-storm":
		p, err := filepath.Abs(filepath.Join(workloadDir, "python_import_storm.py"))
		if err != nil {
			return nil, nil, err
		}
		if driverName == "native" {
			return []string{"/usr/bin/python3", p}, nil, nil
		}
		if driverName == "gvisor-snapshot" {
			code, err := os.ReadFile(p)
			if err != nil {
				return nil, nil, err
			}
			return []string{"/usr/bin/python3", "-c", string(code)}, nil, nil
		}
		return []string{"/usr/bin/python3", "/workspace/python_import_storm.py"}, map[string]string{p: "/workspace/python_import_storm.py"}, nil

	default:
		return nil, nil, fmt.Errorf("unknown workload preset %q (use python, noop, or import-storm)", preset)
	}
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	os.Exit(1)
}
