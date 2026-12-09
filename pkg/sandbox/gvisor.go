package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bustamonica/micro-sandbox-bench/pkg/metrics"
)

// GVisorMode controls whether each sandbox performs a cold Sentry boot or
// restores from a pre-warmed gVisor checkpoint snapshot.
type GVisorMode string

const (
	GVisorModeCold     GVisorMode = "cold"
	GVisorModeSnapshot GVisorMode = "snapshot"
)

// GVisorDriver executes workloads inside gVisor's user-space kernel (Sentry +
// Gofer) using the systrap platform, network=none, and overlay2 CoW rootfs.
type GVisorDriver struct {
	mode      GVisorMode
	workDir   string
	baseDir   string
	ckptDir   string
	stateRoot string
	baseID    string
	bundleDir string
	useSudo   bool
}

func NewGVisorDriver(mode GVisorMode, workDir string) *GVisorDriver {
	return &GVisorDriver{
		mode:    mode,
		workDir: workDir,
		useSudo: os.Geteuid() != 0,
	}
}

func (d *GVisorDriver) Name() string {
	if d.mode == GVisorModeSnapshot {
		return "gvisor-snapshot"
	}
	return "gvisor-systrap"
}

func (d *GVisorDriver) Capabilities() Capabilities {
	caps := Capabilities{
		Name:          d.Name(),
		IsolationTier: TierUserKernel,
		SupportsCoW:   true,
		SupportsSnap:  d.mode == GVisorModeSnapshot,
	}

	path, err := exec.LookPath("runsc")
	if err != nil {
		caps.Available = false
		caps.Reason = "runsc (gVisor) binary not found in PATH"
		return caps
	}

	out, err := exec.Command(path, "--version").CombinedOutput()
	if err == nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(lines) > 0 {
			caps.BinaryVersion = strings.TrimSpace(lines[0])
		}
	}

	if d.mode == GVisorModeSnapshot && os.Geteuid() != 0 {
		if err := exec.Command("sudo", "-n", "true").Run(); err != nil {
			caps.Available = false
			caps.Reason = "gvisor-snapshot requires root or passwordless sudo for runsc create/checkpoint/restore"
			return caps
		}
	}

	caps.Available = true
	return caps
}

func (d *GVisorDriver) Prepare(ctx context.Context) error {
	d.baseDir = filepath.Join(d.workDir, fmt.Sprintf("gvisor-%s-%d", d.mode, os.Getpid()))
	d.stateRoot = filepath.Join(d.baseDir, "state")
	if err := os.MkdirAll(d.stateRoot, 0o755); err != nil {
		return err
	}

	if d.mode != GVisorModeSnapshot {
		return nil
	}

	// Build a warm base OCI container running an idle Python process and
	// checkpoint its Sentry + guest memory pages (pages.img + checkpoint.img).
	d.ckptDir = filepath.Join(d.baseDir, "checkpoint")
	d.bundleDir = filepath.Join(d.baseDir, "base-bundle")
	d.baseID = fmt.Sprintf("msb-base-%d", os.Getpid())

	if err := os.MkdirAll(d.ckptDir, 0o755); err != nil {
		return err
	}
	if err := writeOCIBundle(d.bundleDir, []string{"/usr/bin/python3", "-c", "import time; time.sleep(3600)"}, nil, nil); err != nil {
		return fmt.Errorf("write base OCI bundle: %w", err)
	}

	baseArgs := d.snapshotBaseArgs(d.stateRoot)

	// Important: runsc create/start/restore spawn detached Sentry/Gofer daemons
	// that inherit stdio FDs; redirect to files so exec.Command never blocks on
	// open pipe handles.
	if err := runCommandFileStdio(ctx, d.sudoWrap(append(baseArgs, "create", "--bundle", d.bundleDir, d.baseID)), d.baseDir, "create"); err != nil {
		return fmt.Errorf("runsc create base: %w", err)
	}
	if err := runCommandFileStdio(ctx, d.sudoWrap(append(baseArgs, "start", d.baseID)), d.baseDir, "start"); err != nil {
		return fmt.Errorf("runsc start base: %w", err)
	}

	// Wait briefly for Python interpreter to finish initializing inside Sentry
	// before taking the checkpoint snapshot.
	time.Sleep(150 * time.Millisecond)

	if err := runCommandFileStdio(ctx, d.sudoWrap(append(baseArgs, "checkpoint", "--image-path", d.ckptDir, d.baseID)), d.baseDir, "checkpoint"); err != nil {
		return fmt.Errorf("runsc checkpoint base: %w", err)
	}

	// Delete the stopped base container; subsequent runs restore from ckptDir.
	_ = runCommandFileStdio(ctx, d.sudoWrap(append(baseArgs, "delete", "--force", d.baseID)), d.baseDir, "delbase")
	return nil
}

func (d *GVisorDriver) Cleanup() error {
	if d.baseDir == "" {
		return nil
	}
	// runsc mounts a bind-mounted null-netns file inside stateRoot; detach it
	// cleanly before removing the directory tree.
	nullNetns := filepath.Join(d.stateRoot, "null-netns")
	if _, err := os.Stat(nullNetns); err == nil {
		if d.useSudo {
			_ = exec.Command("sudo", "-n", "umount", "-l", nullNetns).Run()
		} else {
			_ = syscall.Unmount(nullNetns, syscall.MNT_DETACH)
		}
	}
	if err := os.RemoveAll(d.baseDir); err != nil && d.useSudo {
		_ = exec.Command("sudo", "-n", "rm", "-rf", d.baseDir).Run()
	}
	return nil
}

func (d *GVisorDriver) RunOnce(ctx context.Context, spec RunSpec) RunResult {
	if d.mode == GVisorModeSnapshot {
		return d.runSnapshotOnce(ctx, spec)
	}
	return d.runColdOnce(ctx, spec)
}

func (d *GVisorDriver) runColdOnce(ctx context.Context, spec RunSpec) RunResult {
	tStart := time.Now()
	res := RunResult{
		RunID:        spec.RunID,
		Driver:       d.Name(),
		TimestampUTC: tStart.UTC().Format(time.RFC3339Nano),
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if spec.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
		defer cancel()
	}

	// Phase 1: Prepare OCI bundle & ephemeral CoW rootfs structure
	tPrep := time.Now()
	runDir := filepath.Join(d.baseDir, "runs", spec.RunID)
	bundleDir := filepath.Join(runDir, "bundle")
	runRoot := filepath.Join(runDir, "root")
	if err := os.MkdirAll(runRoot, 0o755); err != nil {
		res.Error = err.Error()
		res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
		return res
	}

	if err := writeOCIBundle(bundleDir, spec.Command, spec.Env, spec.BindFilesRO); err != nil {
		res.Error = fmt.Sprintf("write OCI bundle: %v", err)
		res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
		return res
	}
	res.Phases.PrepareCoWNS = time.Since(tPrep).Nanoseconds()

	// Phase 2: Spawn runsc Sentry + Gofer with systrap + overlay2 CoW + network=none
	tSpawn := time.Now()
	ctrID := "msb-" + sanitizeID(spec.RunID)
	args := []string{
		"--rootless",
		"--platform=systrap",
		"--network=none",
		"--overlay2=all:self",
		"--ignore-cgroups",
		"--root=" + runRoot,
		"run",
		"--bundle", bundleDir,
		ctrID,
	}

	cmd := exec.CommandContext(runCtx, "runsc", args...)
	// Setsid isolates runsc from the parent's controlling terminal/session.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		res.Error = fmt.Sprintf("start runsc: %v", err)
		res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
		_ = os.RemoveAll(runDir)
		return res
	}
	res.Phases.SpawnNS = time.Since(tSpawn).Nanoseconds()

	var sampler *metrics.MemorySampler
	if spec.SampleMemory && cmd.Process != nil {
		sampler = metrics.StartMemorySampler(cmd.Process.Pid, 2*time.Millisecond)
	}

	// Phase 3: Wait for Sentry boot + payload execution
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

	// Phase 4: Teardown ephemeral bundle + runsc state
	tTear := time.Now()
	_ = os.RemoveAll(runDir)
	res.Phases.TeardownNS = time.Since(tTear).Nanoseconds()

	res.Stdout = stdout.String()
	res.Stderr = stderr.String()
	if err != nil {
		res.Error = fmt.Sprintf("%v: %s", err, strings.TrimSpace(res.Stderr))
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

func (d *GVisorDriver) runSnapshotOnce(ctx context.Context, spec RunSpec) RunResult {
	tStart := time.Now()
	res := RunResult{
		RunID:        spec.RunID,
		Driver:       d.Name(),
		TimestampUTC: tStart.UTC().Format(time.RFC3339Nano),
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if spec.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
		defer cancel()
	}

	runDir := filepath.Join(d.baseDir, "snap-runs", spec.RunID)
	runStateRoot := filepath.Join(runDir, "state")
	ctrID := "msb-snap-" + sanitizeID(spec.RunID)

	// Phase 1: Prepare isolated per-run --root state directory to eliminate
	// shared state-dir lock contention across parallel restore workers, while
	// reusing the immutable checkpointed OCI bundle spec + --overlay2=all:self.
	tPrep := time.Now()
	if err := os.MkdirAll(runStateRoot, 0o755); err != nil {
		res.Error = err.Error()
		res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
		return res
	}
	res.Phases.PrepareCoWNS = time.Since(tPrep).Nanoseconds()

	// Phase 2: Restore Sentry + guest pages from immutable checkpoint image
	tSpawn := time.Now()
	baseArgs := d.snapshotBaseArgs(runStateRoot)
	restoreCmd := d.sudoWrap(append(append([]string{}, baseArgs...), "restore", "--image-path", d.ckptDir, "--bundle", d.bundleDir, "--detach", ctrID))
	if err := runCommandFileStdio(runCtx, restoreCmd, runDir, "restore"); err != nil {
		res.Error = fmt.Sprintf("runsc restore: %v", err)
		res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
		_ = os.RemoveAll(runDir)
		return res
	}
	res.Phases.SpawnNS = time.Since(tSpawn).Nanoseconds()

	// Phase 3: Execute payload inside the restored warm Sentry sandbox
	tExec := time.Now()
	var snapSampler *metrics.MemorySampler
	if spec.SampleMemory {
		if sentryPID := d.lookupContainerPID(runCtx, baseArgs, ctrID); sentryPID > 0 {
			snapSampler = metrics.StartMemorySampler(sentryPID, 2*time.Millisecond)
		}
	}

	execArgs := append(append([]string{}, baseArgs...), "exec")
	for _, kv := range spec.Env {
		execArgs = append(execArgs, "--env", kv)
	}
	execArgs = append(execArgs, ctrID)
	execArgs = append(execArgs, spec.Command...)
	fullExec := d.sudoWrap(execArgs)

	cmd := exec.CommandContext(runCtx, fullExec[0], fullExec[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	res.Phases.ExecNS = time.Since(tExec).Nanoseconds()

	if snapSampler != nil {
		res.Memory = snapSampler.Stop(cmd.ProcessState)
	} else if cmd.ProcessState != nil {
		if ru, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage); ok && ru != nil {
			res.Memory.RusageMaxRSSKiB = ru.Maxrss
			res.Memory.PeakRSSKiB = ru.Maxrss
		}
	}

	// Phase 4: Tear down restored container (--force terminates Sentry + Gofer cleanly)
	tTear := time.Now()
	delCmd := d.sudoWrap(append(append([]string{}, baseArgs...), "delete", "--force", ctrID))
	_ = runCommandFileStdio(context.Background(), delCmd, runDir, "delete")
	// Detach runsc's per-root null-netns bind mount before removing runDir.
	nullNetns := filepath.Join(runStateRoot, "null-netns")
	if _, statErr := os.Stat(nullNetns); statErr == nil {
		if d.useSudo {
			_ = exec.Command("sudo", "-n", "umount", "-l", nullNetns).Run()
		} else {
			_ = syscall.Unmount(nullNetns, syscall.MNT_DETACH)
		}
	}
	_ = os.RemoveAll(runDir)
	res.Phases.TeardownNS = time.Since(tTear).Nanoseconds()

	res.Stdout = stdout.String()
	res.Stderr = stderr.String()
	if err != nil {
		res.Error = fmt.Sprintf("%v: %s", err, strings.TrimSpace(res.Stderr))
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

func (d *GVisorDriver) snapshotBaseArgs(stateRoot string) []string {
	return []string{
		"runsc",
		"--platform=systrap",
		"--network=none",
		"--overlay2=all:self",
		"--ignore-cgroups",
		"--root=" + stateRoot,
	}
}

func (d *GVisorDriver) sudoWrap(args []string) []string {
	if d.useSudo {
		return append([]string{"sudo", "-n"}, args...)
	}
	return args
}

func (d *GVisorDriver) lookupContainerPID(ctx context.Context, baseArgs []string, ctrID string) int {
	full := d.sudoWrap(append(append([]string{}, baseArgs...), "state", ctrID))
	out, err := exec.CommandContext(ctx, full[0], full[1:]...).Output()
	if err != nil {
		return 0
	}
	var st struct {
		PID int `json:"pid"`
	}
	if err := json.Unmarshal(out, &st); err != nil {
		return 0
	}
	return st.PID
}

func runCommandFileStdio(ctx context.Context, args []string, logDir, tag string) error {
	outPath := filepath.Join(logDir, tag+".out")
	errPath := filepath.Join(logDir, tag+".err")
	fo, err := os.Create(outPath)
	if err != nil {
		return err
	}
	fe, err := os.Create(errPath)
	if err != nil {
		fo.Close()
		return err
	}

	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Stdout = fo
	cmd.Stderr = fe
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	runErr := cmd.Run()
	fo.Close()
	fe.Close()

	if runErr != nil {
		errData, _ := os.ReadFile(errPath)
		return fmt.Errorf("%v (stderr: %s)", runErr, strings.TrimSpace(string(errData)))
	}
	return nil
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	return b.String()
}

type ociMount struct {
	Destination string   `json:"destination"`
	Type        string   `json:"type"`
	Source      string   `json:"source"`
	Options     []string `json:"options,omitempty"`
}

func writeOCIBundle(bundleDir string, command, extraEnv []string, bindFilesRO map[string]string) error {
	rootfs := filepath.Join(bundleDir, "rootfs")
	for _, sub := range []string{"bin", "usr", "lib", "lib64", "tmp", "proc", "dev", "etc", "workspace", "dev/shm"} {
		if err := os.MkdirAll(filepath.Join(rootfs, sub), 0o755); err != nil {
			return err
		}
	}

	mounts := []ociMount{
		{Destination: "/proc", Type: "proc", Source: "proc"},
		{Destination: "/dev", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "strictatime", "mode=755"}},
		{Destination: "/dev/shm", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "noexec", "nodev", "mode=1777"}},
		{Destination: "/tmp", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "nodev", "mode=1777"}},
		{Destination: "/workspace", Type: "tmpfs", Source: "tmpfs", Options: []string{"nosuid", "nodev", "mode=1777"}},
	}

	for _, dir := range []string{"/usr", "/lib", "/lib64", "/bin", "/etc/alternatives"} {
		if _, err := os.Stat(dir); err == nil {
			if err := os.MkdirAll(filepath.Join(rootfs, strings.TrimPrefix(dir, "/")), 0o755); err != nil {
				return err
			}
			mounts = append(mounts, ociMount{
				Destination: dir,
				Type:        "bind",
				Source:      dir,
				Options:     []string{"rbind", "ro"},
			})
		}
	}

	for hostPath, guestPath := range bindFilesRO {
		target := filepath.Join(rootfs, strings.TrimPrefix(guestPath, "/"))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if f, err := os.Create(target); err == nil {
			f.Close()
		}
		mounts = append(mounts, ociMount{
			Destination: guestPath,
			Type:        "bind",
			Source:      hostPath,
			Options:     []string{"bind", "ro"},
		})
	}

	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/tmp",
		"PYTHONDONTWRITEBYTECODE=1",
	}
	env = append(env, extraEnv...)

	spec := map[string]any{
		"ociVersion": "1.0.0",
		"process": map[string]any{
			"terminal": false,
			"user":     map[string]int{"uid": 0, "gid": 0},
			"args":     command,
			"env":      env,
			"cwd":      "/workspace",
			"capabilities": map[string]any{
				"bounding":    []string{},
				"effective":   []string{},
				"inheritable": []string{},
				"permitted":   []string{},
				"ambient":     []string{},
			},
			"noNewPrivileges": true,
		},
		"root": map[string]any{
			"path":     "rootfs",
			"readonly": true,
		},
		"hostname": "sbx-gvisor",
		"mounts":   mounts,
		"linux": map[string]any{
			"namespaces": []map[string]string{
				{"type": "pid"},
				{"type": "network"},
				{"type": "ipc"},
				{"type": "uts"},
				{"type": "mount"},
			},
		},
	}

	data, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(bundleDir, "config.json"), data, 0o644)
}
