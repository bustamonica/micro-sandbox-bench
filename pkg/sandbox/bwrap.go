package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bustamonica/micro-sandbox-bench/pkg/cow"
	"github.com/bustamonica/micro-sandbox-bench/pkg/metrics"
	"github.com/bustamonica/micro-sandbox-bench/pkg/seccomp"
)

// BwrapDriver implements lightweight Linux namespace isolation using bubblewrap.
// When enableCoW is true, each sandbox run mounts an ephemeral kernel overlayfs
// copy-on-write layer over a shared read-only snapshot directory.
// When enableSeccomp is true, a compiled Linux cBPF seccomp deny-list is passed
// via `--seccomp 3` to block host dmesg (`syslog`), `keyctl`, `io_uring`, `bpf`,
// and namespace escape syscalls at the kernel boundary.
type BwrapDriver struct {
	enableCoW     bool
	enableSeccomp bool
	useCoWPool    bool
	bpfProg       []byte
	workDir       string
	lowerDir      string
	cowPool       *cow.OverlayPool
	useSudo       bool
}

func NewBwrapDriver(enableCoW bool, workDir string) *BwrapDriver {
	return &BwrapDriver{
		enableCoW: enableCoW,
		workDir:   workDir,
		useSudo:   os.Geteuid() != 0,
	}
}

func NewBwrapSeccompDriver(enableCoW bool, workDir string) *BwrapDriver {
	return &BwrapDriver{
		enableCoW:     enableCoW,
		enableSeccomp: true,
		workDir:       workDir,
		useSudo:       os.Geteuid() != 0,
	}
}

func NewBwrapSeccompCoWPoolDriver(workDir string) *BwrapDriver {
	return &BwrapDriver{
		enableCoW:     true,
		enableSeccomp: true,
		useCoWPool:    true,
		workDir:       workDir,
		useSudo:       os.Geteuid() != 0,
	}
}

func (d *BwrapDriver) Name() string {
	if d.enableSeccomp && d.enableCoW && d.useCoWPool {
		return "bwrap-seccomp-cow-pool"
	}
	if d.enableSeccomp && d.enableCoW {
		return "bwrap-seccomp-cow"
	}
	if d.enableSeccomp {
		return "bwrap-seccomp"
	}
	if d.enableCoW {
		return "bwrap-cow"
	}
	return "bwrap"
}

func (d *BwrapDriver) Capabilities() Capabilities {
	caps := Capabilities{
		Name:          d.Name(),
		IsolationTier: TierNamespaces,
		SupportsCoW:   d.enableCoW,
		SupportsSnap:  d.enableCoW,
	}

	path, err := exec.LookPath("bwrap")
	if err != nil {
		caps.Available = false
		caps.Reason = "bwrap binary not found in PATH"
		return caps
	}

	out, err := exec.Command(path, "--version").CombinedOutput()
	if err == nil {
		caps.BinaryVersion = strings.TrimSpace(string(out))
	}

	// Quick smoke probe to verify user namespaces are permitted by kernel/AppArmor.
	probe := exec.Command(path, "--ro-bind", "/", "/", "--unshare-user", "--unshare-pid", "--", "/bin/true")
	if err := probe.Run(); err != nil {
		caps.Available = false
		caps.Reason = fmt.Sprintf("bwrap userns smoke check failed: %v", err)
		return caps
	}

	if d.enableCoW && os.Geteuid() != 0 {
		// Verify passwordless sudo mount works for kernel overlayfs.
		if err := exec.Command("sudo", "-n", "true").Run(); err != nil {
			caps.Available = false
			caps.Reason = "bwrap-cow requires root or passwordless sudo for kernel overlayfs mount"
			return caps
		}
	}

	caps.Available = true
	return caps
}

func (d *BwrapDriver) Prepare(_ context.Context) error {
	if d.enableSeccomp {
		prog, err := seccomp.CompileStrictDenyList()
		if err != nil {
			return fmt.Errorf("compile seccomp cBPF: %w", err)
		}
		d.bpfProg = prog
	}
	if !d.enableCoW {
		return nil
	}
	d.lowerDir = filepath.Join(d.workDir, "bwrap-cow-lower")
	if err := os.MkdirAll(d.lowerDir, 0o755); err != nil {
		return fmt.Errorf("create lowerdir: %w", err)
	}
	// Populate read-only base snapshot files shared across all parallel sandboxes.
	seed := filepath.Join(d.lowerDir, "snapshot_base.txt")
	if err := os.WriteFile(seed, []byte("immutable-cow-base-layer\n"), 0o644); err != nil {
		return err
	}
	if d.useCoWPool {
		poolBase := filepath.Join(d.workDir, fmt.Sprintf("bwrap-cow-pool-%d", os.Getpid()))
		d.cowPool = cow.NewOverlayPool(poolBase, d.lowerDir, d.useSudo, 24, 4)
	}
	return nil
}

func (d *BwrapDriver) Cleanup() error {
	if d.cowPool != nil {
		d.cowPool.Close()
		d.cowPool = nil
	}
	if d.lowerDir != "" {
		return os.RemoveAll(d.lowerDir)
	}
	return nil
}

func (d *BwrapDriver) RunOnce(ctx context.Context, spec RunSpec) RunResult {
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

	// Phase 1: Optional Copy-on-Write overlayfs setup (pooled or inline)
	var ovl *cow.OverlayMount
	if d.enableCoW {
		if d.cowPool != nil {
			m, waitNS, err := d.cowPool.Acquire(runCtx)
			if err != nil {
				res.Error = fmt.Sprintf("cow pool acquire: %v", err)
				res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
				return res
			}
			ovl = m
			res.Phases.PrepareCoWNS = waitNS
		} else {
			base := filepath.Join(d.workDir, "bwrap-cow-runs", spec.RunID)
			m, err := cow.MountOverlay(base, d.lowerDir, d.useSudo)
			if err != nil {
				res.Error = fmt.Sprintf("cow mount: %v", err)
				res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
				return res
			}
			ovl = m
			res.Phases.PrepareCoWNS = m.SetupNS
		}
	}

	// Construct tightly-scoped bubblewrap arguments:
	// - Full namespace isolation (--unshare-all: user, ipc, pid, net, uts, cgroup)
	// - Drop all host capabilities (--cap-drop ALL)
	// - New session (--new-session) to block TIOCSTI terminal injection
	// - Read-only host runtime libraries, fresh /proc, /dev, /tmp, /dev/shm
	args := []string{
		"--unshare-all",
		"--hostname", "sbx-bwrap",
		"--die-with-parent",
		"--new-session",
		"--cap-drop", "ALL",
		"--clearenv",
		"--setenv", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"--setenv", "HOME", "/tmp",
		"--setenv", "PYTHONDONTWRITEBYTECODE", "1",
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
		"--tmpfs", "/dev/shm",
		"--dir", "/etc",
		"--dir", "/workspace",
	}

	for _, dir := range []string{"/usr", "/lib", "/lib64", "/bin", "/etc/alternatives"} {
		if _, err := os.Stat(dir); err == nil {
			args = append(args, "--ro-bind", dir, dir)
		}
	}

	if ovl != nil {
		args = append(args, "--bind", ovl.MergedDir, "/workspace")
	}

	for hostPath, guestPath := range spec.BindFilesRO {
		args = append(args, "--ro-bind", hostPath, guestPath)
	}

	for _, kv := range spec.Env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			args = append(args, "--setenv", k, v)
		}
	}

	if os.Geteuid() == 0 {
		args = append(args, "--uid", "1000", "--gid", "1000")
	}

	var seccompR *os.File
	if d.enableSeccomp && len(d.bpfProg) > 0 {
		r, w, err := os.Pipe()
		if err != nil {
			res.Error = fmt.Sprintf("seccomp pipe: %v", err)
			if ovl != nil {
				_, _ = ovl.Teardown()
			}
			res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
			return res
		}
		_, _ = w.Write(d.bpfProg)
		_ = w.Close()
		seccompR = r
		args = append(args, "--seccomp", "3")
	}

	args = append(args, "--chdir", "/workspace", "--")
	args = append(args, spec.Command...)

	// Phase 2: Spawn bwrap process
	tSpawn := time.Now()
	cmd := exec.CommandContext(runCtx, "bwrap", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if seccompR != nil {
		cmd.ExtraFiles = []*os.File{seccompR}
		defer seccompR.Close()
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		res.Error = fmt.Sprintf("start bwrap: %v", err)
		if ovl != nil {
			tdNS, _ := ovl.Teardown()
			res.Phases.TeardownNS = tdNS
		}
		res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
		return res
	}
	res.Phases.SpawnNS = time.Since(tSpawn).Nanoseconds()

	var sampler *metrics.MemorySampler
	if spec.SampleMemory && cmd.Process != nil {
		sampler = metrics.StartMemorySampler(cmd.Process.Pid, 2*time.Millisecond)
	}

	// Phase 3: Wait for sandboxed execution
	tExec := time.Now()
	err := cmd.Wait()
	res.Phases.ExecNS = time.Since(tExec).Nanoseconds()

	if sampler != nil {
		res.Memory = sampler.Stop(cmd.ProcessState)
	} else {
		metrics.PopulateRusage(&res.Memory, cmd.ProcessState)
	}

	// Phase 4: CoW teardown & dirty byte accounting (async reaper when pooled)
	if ovl != nil {
		res.CoWDirtyBytes = ovl.DirtyBytes()
		if d.cowPool != nil {
			res.Phases.TeardownNS = d.cowPool.Release(ovl)
		} else {
			tdNS, _ := ovl.Teardown()
			res.Phases.TeardownNS = tdNS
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
