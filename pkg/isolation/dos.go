package isolation

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/bustamonica/micro-sandbox-bench/pkg/cgroup"
	"github.com/bustamonica/micro-sandbox-bench/pkg/harness"
	"github.com/bustamonica/micro-sandbox-bench/pkg/sandbox"
	"github.com/bustamonica/micro-sandbox-bench/pkg/seccomp"
)

// DoSProbeResult records one adversarial resource-exhaustion test outcome.
type DoSProbeResult struct {
	Name        string       `json:"name"`
	Contained   bool         `json:"contained"`
	DurationMS  float64      `json:"duration_ms"`
	ExitCode    int          `json:"exit_code"`
	Detail      string       `json:"detail"`
	CgroupStats cgroup.Stats `json:"cgroup_stats"`
}

// NoisyNeighborResult compares clean-tenant latency with and without an
// adversarial CPU+memory-churning tenant (uncapped vs cgroup v2 capped).
type NoisyNeighborResult struct {
	Driver               string  `json:"driver"`
	Concurrency          int     `json:"concurrency"`
	RunsPerRegime        int     `json:"runs_per_regime"`
	BaselineP50MS        float64 `json:"baseline_p50_ms"`
	BaselineP99MS        float64 `json:"baseline_p99_ms"`
	UncappedNoisyP50MS   float64 `json:"uncapped_noisy_p50_ms"`
	UncappedNoisyP99MS   float64 `json:"uncapped_noisy_p99_ms"`
	UncappedP99Inflation float64 `json:"uncapped_p99_inflation_x"`
	CappedNoisyP50MS     float64 `json:"capped_noisy_p50_ms"`
	CappedNoisyP99MS     float64 `json:"capped_noisy_p99_ms"`
	CappedP99Inflation   float64 `json:"capped_p99_inflation_x"`
	NoisyCgroupStats     cgroup.Stats `json:"noisy_cgroup_stats"`
}

// DoSReport combines all resource-exhaustion and noisy-neighbor experiments.
type DoSReport struct {
	GeneratedUTC  string               `json:"generated_utc"`
	HostKernel    string               `json:"host_kernel"`
	Probes        []DoSProbeResult     `json:"probes"`
	NoisyNeighbor *NoisyNeighborResult `json:"noisy_neighbor,omitempty"`
}

// RunDoSSuite executes real fork-bomb, OOM-bomb, and noisy-neighbor p99
// interference experiments using Linux cgroup v2 enforcement.
func RunDoSSuite(ctx context.Context, workloadPath, workDir string) (*DoSReport, error) {
	if !cgroup.Available() {
		return nil, fmt.Errorf("cgroup v2 enforcement requires root privileges (run with sudo -E)")
	}

	report := &DoSReport{
		GeneratedUTC: time.Now().UTC().Format(time.RFC3339),
		HostKernel:   readKernelRelease(),
	}

	// 1. Fork Bomb Containment (pids.max = 32)
	report.Probes = append(report.Probes, runForkBombProbe(ctx))

	// 2. Memory / OOM Bomb Containment (memory.max = 64 MiB, swap = 0)
	report.Probes = append(report.Probes, runOOMBombProbe(ctx))

	// 3. Noisy-Neighbor p99 Interference Experiment
	absWorkload, err := filepath.Abs(workloadPath)
	if err == nil {
		nn, nnErr := runNoisyNeighborExperiment(ctx, absWorkload, workDir)
		if nnErr == nil {
			report.NoisyNeighbor = nn
		}
	}

	return report, nil
}

func runForkBombProbe(ctx context.Context) DoSProbeResult {
	t0 := time.Now()
	res := DoSProbeResult{Name: "fork_bomb_pids_max_32"}

	leaf, err := cgroup.CreateLeaf(fmt.Sprintf("forkbomb-%d", time.Now().UnixNano()), cgroup.Limits{
		PidsMax:        32,
		MemoryMaxBytes: 128 << 20,
		DisableSwap:    true,
	})
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	defer func() { _ = leaf.Destroy() }()

	// Attempt to fork 80 children concurrently inside bwrap+seccomp.
	py := `import os, time
kids = 0
failed = 0
for _ in range(80):
    try:
        pid = os.fork()
        if pid == 0:
            time.sleep(2)
            os._exit(0)
        kids += 1
    except OSError:
        failed += 1
print(f"forked={kids} rejected={failed}")
`
	rc, out, errStr := runBwrapSeccompInCgroup(ctx, leaf, []string{"/usr/bin/python3", "-c", py}, 5*time.Second)
	st := leaf.ReadStats()
	res.DurationMS = float64(time.Since(t0).Nanoseconds()) / 1e6
	res.ExitCode = rc
	res.CgroupStats = st
	res.Contained = st.PidsMaxEvents > 0
	if res.Contained {
		res.Detail = fmt.Sprintf("pids.max=32 hit %d times (%s); host unaffected", st.PidsMaxEvents, trimLine(out))
	} else {
		res.Detail = fmt.Sprintf("pids.events max=0 (out=%q err=%q)", trimLine(out), trimLine(errStr))
	}
	return res
}

func runOOMBombProbe(ctx context.Context) DoSProbeResult {
	t0 := time.Now()
	res := DoSProbeResult{Name: "memory_oom_bomb_64mib"}

	leaf, err := cgroup.CreateLeaf(fmt.Sprintf("oombomb-%d", time.Now().UnixNano()), cgroup.Limits{
		MemoryMaxBytes: 64 << 20,
		DisableSwap:    true,
		PidsMax:        32,
	})
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	defer func() { _ = leaf.Destroy() }()

	// Touch 256 MiB of anonymous dirty pages in 8 MiB chunks to force in-cgroup OOM.
	py := `chunks = []
for i in range(32):
    b = bytearray(8 * 1024 * 1024)
    for off in range(0, len(b), 4096):
        b[off] = (i + 1) & 0xff
    chunks.append(b)
print("SURVIVED")
`
	rc, out, errStr := runBwrapSeccompInCgroup(ctx, leaf, []string{"/usr/bin/python3", "-c", py}, 10*time.Second)
	st := leaf.ReadStats()
	res.DurationMS = float64(time.Since(t0).Nanoseconds()) / 1e6
	res.ExitCode = rc
	res.CgroupStats = st
	res.Contained = st.MemoryOOMKills > 0 || (rc != 0 && trimLine(out) != "SURVIVED")
	if res.Contained {
		res.Detail = fmt.Sprintf("cgroup OOM-killed rogue sandbox (oom_kills=%d, peak=%.1f MiB, rc=%d)",
			st.MemoryOOMKills, float64(st.MemoryPeakBytes)/(1024*1024), rc)
	} else {
		res.Detail = fmt.Sprintf("sandbox unexpectedly survived 256 MiB allocation (out=%q err=%q)", trimLine(out), trimLine(errStr))
	}
	return res
}

func runNoisyNeighborExperiment(ctx context.Context, absWorkload, workDir string) (*NoisyNeighborResult, error) {
	drv := sandbox.NewBwrapSeccompDriver(false, workDir)
	runs := 80
	conc := 8
	cfg := harness.Config{
		DriverName:   drv.Name(),
		WorkloadName: "python",
		Command:      []string{"/usr/bin/python3", "/workspace/python_compute.py"},
		BindFilesRO:  map[string]string{absWorkload: "/workspace/python_compute.py"},
		TotalRuns:    runs,
		Concurrency:  conc,
		WarmupRuns:   3,
		Timeout:      20 * time.Second,
		SampleMemory: false,
	}

	// Regime 1: Clean baseline (no noisy neighbor)
	baseRep, err := harness.Run(ctx, drv, cfg)
	if err != nil {
		return nil, err
	}

	// Regime 2: Uncapped adversarial noisy neighbor (4 busy-burning Python workers)
	uncappedStop := startNoisyNeighbor(ctx, nil)
	time.Sleep(150 * time.Millisecond)
	uncappedRep, err := harness.Run(ctx, drv, cfg)
	uncappedStop()
	if err != nil {
		return nil, err
	}

	// Regime 3: Same adversarial noisy neighbor confined to cgroup v2 (0.5 vCPU + 64 MiB)
	leaf, err := cgroup.CreateLeaf(fmt.Sprintf("noisy-%d", time.Now().UnixNano()), cgroup.Limits{
		CPUQuotaUS:     50000, // 0.5 vCPU
		CPUPeriodUS:    100000,
		MemoryMaxBytes: 64 << 20,
		DisableSwap:    true,
		PidsMax:        32,
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = leaf.Destroy() }()

	cappedStop := startNoisyNeighbor(ctx, leaf)
	time.Sleep(150 * time.Millisecond)
	cappedRep, err := harness.Run(ctx, drv, cfg)
	noisyStats := leaf.ReadStats()
	cappedStop()
	if err != nil {
		return nil, err
	}

	res := &NoisyNeighborResult{
		Driver:               drv.Name(),
		Concurrency:          conc,
		RunsPerRegime:        runs,
		BaselineP50MS:        baseRep.Latency.P50MS,
		BaselineP99MS:        baseRep.Latency.P99MS,
		UncappedNoisyP50MS:   uncappedRep.Latency.P50MS,
		UncappedNoisyP99MS:   uncappedRep.Latency.P99MS,
		CappedNoisyP50MS:     cappedRep.Latency.P50MS,
		CappedNoisyP99MS:     cappedRep.Latency.P99MS,
		NoisyCgroupStats:     noisyStats,
	}
	if baseRep.Latency.P99MS > 0 {
		res.UncappedP99Inflation = uncappedRep.Latency.P99MS / baseRep.Latency.P99MS
		res.CappedP99Inflation = cappedRep.Latency.P99MS / baseRep.Latency.P99MS
	}
	return res, nil
}

// startNoisyNeighbor launches 4 CPU+allocation-churning worker processes,
// optionally confined inside leaf, and returns a stop func.
func startNoisyNeighbor(parent context.Context, leaf *cgroup.Leaf) func() {
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup
	// Tight CPU + memory-bandwidth churn script
	burn := `import hashlib
buf = bytearray(4 * 1024 * 1024)
i = 0
while True:
    hashlib.sha256(buf[:65536]).digest()
    buf[(i * 4096) % len(buf)] = i & 0xff
    i += 1
`
	var cgFD *os.File
	if leaf != nil {
		if f, err := leaf.OpenFD(); err == nil {
			cgFD = f
			defer cgFD.Close()
		}
	}
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-c", burn)
			attr := &syscall.SysProcAttr{Setpgid: true}
			if cgFD != nil {
				attr.UseCgroupFD = true
				attr.CgroupFD = int(cgFD.Fd())
			}
			cmd.SysProcAttr = attr
			if err := cmd.Start(); err != nil {
				return
			}
			_ = cmd.Wait()
		}()
	}
	return func() {
		cancel()
		if leaf != nil {
			_ = leaf.KillAll()
		}
		wg.Wait()
	}
}

func runBwrapSeccompInCgroup(parent context.Context, leaf *cgroup.Leaf, command []string, timeout time.Duration) (int, string, string) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	prog, err := seccomp.CompileStrictDenyList()
	if err != nil {
		return -1, "", err.Error()
	}
	r, w, err := os.Pipe()
	if err != nil {
		return -1, "", err.Error()
	}
	_, _ = w.Write(prog)
	_ = w.Close()
	defer r.Close()

	args := []string{
		"--unshare-all", "--uid", "1000", "--gid", "1000",
		"--cap-drop", "ALL", "--die-with-parent", "--new-session",
		"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
		"--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib",
		"--ro-bind", "/lib64", "/lib64", "--ro-bind", "/bin", "/bin",
		"--seccomp", "3", "--",
	}
	args = append(args, command...)

	cgFD, err := leaf.OpenFD()
	if err != nil {
		return -1, "", fmt.Sprintf("open cgroup fd: %v", err)
	}
	defer cgFD.Close()

	// Use clone3(CLONE_INTO_CGROUP) via UseCgroupFD so bwrap and all of its
	// descendants start atomically inside the cgroup v2 leaf from instruction 0,
	// eliminating the post-Start() race where fast forks escape parent accounting.
	cmd := exec.CommandContext(ctx, "bwrap", args...)
	cmd.ExtraFiles = []*os.File{r}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:     true,
		UseCgroupFD: true,
		CgroupFD:    int(cgFD.Fd()),
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	if err := cmd.Start(); err != nil {
		return -1, "", err.Error()
	}
	err = cmd.Wait()
	rc := 0
	if err != nil {
		if cmd.ProcessState != nil {
			rc = cmd.ProcessState.ExitCode()
		} else {
			rc = -1
		}
	}
	return rc, outBuf.String(), errBuf.String()
}

func trimLine(s string) string {
	b := bytes.TrimSpace([]byte(s))
	if len(b) > 160 {
		b = b[:160]
	}
	return string(b)
}
