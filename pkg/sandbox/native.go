package sandbox

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/bustamonica/micro-sandbox-bench/pkg/metrics"
)

// NativeDriver runs workloads directly on the host OS without sandboxing.
// It serves as the zero-isolation lower-bound latency and memory baseline.
type NativeDriver struct{}

func NewNativeDriver() *NativeDriver {
	return &NativeDriver{}
}

func (d *NativeDriver) Name() string { return "native" }

func (d *NativeDriver) Capabilities() Capabilities {
	return Capabilities{
		Name:          d.Name(),
		Available:     true,
		BinaryVersion: "linux-execve",
		IsolationTier: TierNone,
		SupportsCoW:   false,
		SupportsSnap:  false,
	}
}

func (d *NativeDriver) Prepare(_ context.Context) error { return nil }
func (d *NativeDriver) Cleanup() error                  { return nil }

func (d *NativeDriver) RunOnce(ctx context.Context, spec RunSpec) RunResult {
	tStart := time.Now()
	res := RunResult{
		RunID:        spec.RunID,
		Driver:       d.Name(),
		TimestampUTC: tStart.UTC().Format(time.RFC3339Nano),
	}

	if len(spec.Command) == 0 {
		res.Error = "empty command"
		return res
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if spec.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
		defer cancel()
	}

	tSpawn := time.Now()
	cmd := exec.CommandContext(runCtx, spec.Command[0], spec.Command[1:]...)
	cmd.Env = append(os.Environ(), spec.Env...)
	if spec.WorkDir != "" {
		cmd.Dir = spec.WorkDir
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		res.Error = err.Error()
		res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
		return res
	}
	res.Phases.SpawnNS = time.Since(tSpawn).Nanoseconds()

	var sampler *metrics.MemorySampler
	if spec.SampleMemory && cmd.Process != nil {
		sampler = metrics.StartMemorySampler(cmd.Process.Pid, 2*time.Millisecond)
	}

	tExec := time.Now()
	err := cmd.Wait()
	res.Phases.ExecNS = time.Since(tExec).Nanoseconds()

	if sampler != nil {
		res.Memory = sampler.Stop(cmd.ProcessState)
	} else if cmd.ProcessState != nil {
		if ru, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage); ok && ru != nil {
			res.Memory.RusageMaxRSSKiB = ru.Maxrss
			res.Memory.PeakRSSKiB = ru.Maxrss
		}
	}

	res.Stdout = stdout.String()
	res.Stderr = stderr.String()
	if err != nil {
		res.Error = err.Error()
		if cmd.ProcessState != nil {
			res.ExitCode = cmd.ProcessState.ExitCode()
		} else {
			res.ExitCode = -1
		}
	} else {
		res.Success = true
	}

	res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
	return res
}
