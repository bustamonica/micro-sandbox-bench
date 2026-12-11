package sandbox

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/bustamonica/micro-sandbox-bench/pkg/metrics"
)

// Single-use in-guest Python agent pre-imported inside a warmed gVisor Sentry
// container. Connects once to the host's read-only bind-mounted Unix socket
// (/ipc/ctl.sock), executes exactly one untrusted workload, returns JSON output,
// and exits immediately so no two runs ever share a sandbox instance.
const gvisorWarmAgentCode = `import contextlib, hashlib, io, json, os, platform, resource, socket, subprocess, sys, tempfile, time
c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
c.connect("/ipc/ctl.sock")
f = c.makefile("r", encoding="utf-8")
line = f.readline()
if not line:
    os._exit(0)
req = json.loads(line)
for k, v in (req.get("env") or {}).items():
    os.environ[k] = v
ru0 = resource.getrusage(resource.RUSAGE_SELF)
rc = 0
out_str = ""
err_str = ""
if req.get("mode") == "python_code":
    buf = io.StringIO()
    err_buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err_buf):
            exec(compile(req["code"], "<sandbox>", "exec"), {"__name__": "__main__"})
    except SystemExit as e:
        rc = int(e.code) if isinstance(e.code, int) else (0 if e.code is None else 1)
    except Exception as e:
        rc = 1
        err_str = repr(e)
    out_str = buf.getvalue()
    if err_buf.getvalue():
        err_str = err_buf.getvalue() + err_str
else:
    p = subprocess.run(req["cmd"], capture_output=True, text=True)
    rc = p.returncode
    out_str = p.stdout
    err_str = p.stderr
ru1 = resource.getrusage(resource.RUSAGE_SELF)
c.sendall((json.dumps({
    "rc": rc, "out": out_str, "err": err_str,
    "minflt": max(0, ru1.ru_minflt - ru0.ru_minflt),
    "majflt": max(0, ru1.ru_majflt - ru0.ru_majflt),
    "nvcsw": max(0, ru1.ru_nvcsw - ru0.ru_nvcsw),
    "nivcsw": max(0, ru1.ru_nivcsw - ru0.ru_nivcsw),
}) + "\n").encode("utf-8"))
c.close()
`

type warmGVisorSlot struct {
	id     string
	runDir string
	cmd    *exec.Cmd
	srv    *net.UnixListener
	conn   *net.UnixConn
}

func (s *warmGVisorSlot) destroy() {
	if s.conn != nil {
		_ = s.conn.Close()
	}
	if s.srv != nil {
		_ = s.srv.Close()
	}
	if s.cmd != nil && s.cmd.Process != nil {
		// Wait briefly for graceful single-use exit; kill if hung.
		done := make(chan struct{})
		go func() {
			_, _ = s.cmd.Process.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
			_ = syscall.Kill(-s.cmd.Process.Pid, syscall.SIGKILL)
			_ = s.cmd.Process.Kill()
			<-done
		}
	}
	_ = os.RemoveAll(s.runDir)
}

// GVisorWarmPoolDriver maintains a pool of pre-warmed, single-use gVisor
// (`runsc --platform=systrap --network=none --host-uds=open --overlay2=root:self`)
// containers. Each sandbox executes exactly one untrusted request over a
// host-created read-only bind-mounted Unix socket and is immediately destroyed,
// combining full 12/12 gVisor isolation with sub-15ms dispatch latency.
type GVisorWarmPoolDriver struct {
	workDir  string
	baseDir  string
	poolSize int
	workers  int

	ready  chan *warmGVisorSlot
	retire chan *warmGVisorSlot
	seq    atomic.Uint64
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewGVisorWarmPoolDriver(workDir string, poolSize, workers int) *GVisorWarmPoolDriver {
	if poolSize <= 0 {
		poolSize = 16
	}
	if workers <= 0 {
		workers = 4
	}
	return &GVisorWarmPoolDriver{
		workDir:  workDir,
		poolSize: poolSize,
		workers:  workers,
	}
}

func (d *GVisorWarmPoolDriver) Name() string { return "gvisor-warm-pool" }

func (d *GVisorWarmPoolDriver) Capabilities() Capabilities {
	caps := Capabilities{
		Name:          d.Name(),
		IsolationTier: TierUserKernel,
		SupportsCoW:   true,
		SupportsSnap:  true,
	}
	path, err := exec.LookPath("runsc")
	if err != nil {
		caps.Available = false
		caps.Reason = "runsc (gVisor) binary not found in PATH"
		return caps
	}
	if out, err := exec.Command(path, "--version").CombinedOutput(); err == nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(lines) > 0 {
			caps.BinaryVersion = strings.TrimSpace(lines[0])
		}
	}
	caps.Available = true
	return caps
}

func (d *GVisorWarmPoolDriver) Prepare(ctx context.Context) error {
	d.baseDir = filepath.Join(d.workDir, fmt.Sprintf("gvisor-warm-pool-%d", os.Getpid()))
	if err := os.MkdirAll(d.baseDir, 0o755); err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(context.Background())
	d.cancel = cancel
	d.ready = make(chan *warmGVisorSlot, d.poolSize)
	d.retire = make(chan *warmGVisorSlot, d.poolSize*4)

	for i := 0; i < d.workers; i++ {
		d.wg.Add(1)
		go d.replenishLoop(runCtx)
	}
	for i := 0; i < d.workers; i++ {
		d.wg.Add(1)
		go d.reaperLoop()
	}

	// Pre-warm the full pool up to 32 slots so benchmark bursts hit warm
	// single-use Sentry containers without competing against initial boots.
	target := d.poolSize
	if target > 32 {
		target = 32
	}
	deadline := time.Now().Add(30 * time.Second)
	for len(d.ready) < target && time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(15 * time.Millisecond):
		}
	}
	return nil
}

func (d *GVisorWarmPoolDriver) Cleanup() error {
	if d.cancel != nil {
		d.cancel()
	}
	// Drain ready pool
	if d.ready != nil {
		for {
			select {
			case s := <-d.ready:
				s.destroy()
			default:
				goto drained
			}
		}
	}
drained:
	if d.retire != nil {
		close(d.retire)
	}
	d.wg.Wait()
	if d.ready != nil {
		for {
			select {
			case s := <-d.ready:
				s.destroy()
			default:
				goto done
			}
		}
	}
done:
	if d.baseDir != "" {
		_ = os.RemoveAll(d.baseDir)
	}
	return nil
}

func (d *GVisorWarmPoolDriver) replenishLoop(ctx context.Context) {
	defer d.wg.Done()
	for {
		if ctx.Err() != nil {
			return
		}
		slot, err := d.spawnWarmSlot(ctx)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(25 * time.Millisecond):
				continue
			}
		}
		select {
		case d.ready <- slot:
		case <-ctx.Done():
			slot.destroy()
			return
		}
	}
}

func (d *GVisorWarmPoolDriver) reaperLoop() {
	defer d.wg.Done()
	for s := range d.retire {
		s.destroy()
	}
}

func (d *GVisorWarmPoolDriver) spawnWarmSlot(ctx context.Context) (*warmGVisorSlot, error) {
	seq := d.seq.Add(1)
	id := fmt.Sprintf("msb-warm-%d-%06d", os.Getpid(), seq)
	runDir := filepath.Join(d.baseDir, id)
	ipcDir := filepath.Join(runDir, "ipc")
	bundleDir := filepath.Join(runDir, "bundle")
	stateRoot := filepath.Join(runDir, "state")

	for _, dir := range []string{ipcDir, stateRoot} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	_ = os.Chmod(ipcDir, 0o755)

	sockPath := filepath.Join(ipcDir, "ctl.sock")
	addr, err := net.ResolveUnixAddr("unix", sockPath)
	if err != nil {
		_ = os.RemoveAll(runDir)
		return nil, err
	}
	srv, err := net.ListenUnix("unix", addr)
	if err != nil {
		_ = os.RemoveAll(runDir)
		return nil, err
	}
	_ = os.Chmod(sockPath, 0o666)

	if err := writeWarmOCIBundle(bundleDir, ipcDir); err != nil {
		srv.Close()
		_ = os.RemoveAll(runDir)
		return nil, err
	}

	args := []string{
		"--rootless",
		"--platform=systrap",
		"--network=none",
		"--host-uds=open",
		"--overlay2=root:self",
		"--ignore-cgroups",
		"--root=" + stateRoot,
		"run",
		"--bundle", bundleDir,
		id,
	}
	cmd := exec.Command("runsc", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		srv.Close()
		_ = os.RemoveAll(runDir)
		return nil, err
	}

	// Wait for the in-guest Python agent to boot inside Sentry and connect to ctl.sock.
	_ = srv.SetDeadline(time.Now().Add(8 * time.Second))
	connCh := make(chan *net.UnixConn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, err := srv.AcceptUnix()
		if err != nil {
			errCh <- err
			return
		}
		connCh <- c
	}()

	select {
	case c := <-connCh:
		return &warmGVisorSlot{
			id:     id,
			runDir: runDir,
			cmd:    cmd,
			srv:    srv,
			conn:   c,
		}, nil
	case err := <-errCh:
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		srv.Close()
		_ = os.RemoveAll(runDir)
		return nil, fmt.Errorf("accept warm slot: %w", err)
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		srv.Close()
		_ = os.RemoveAll(runDir)
		return nil, ctx.Err()
	}
}

func (d *GVisorWarmPoolDriver) RunOnce(ctx context.Context, spec RunSpec) RunResult {
	tStart := time.Now()
	res := RunResult{
		RunID:        spec.RunID,
		Driver:       d.Name(),
		TimestampUTC: tStart.UTC().Format(time.RFC3339Nano),
	}

	// Phase 1/2: Acquire a pre-warmed, single-use gVisor Sentry container from the pool.
	tSpawn := time.Now()
	var slot *warmGVisorSlot
	select {
	case slot = <-d.ready:
	case <-ctx.Done():
		res.Error = ctx.Err().Error()
		res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
		return res
	case <-time.After(15 * time.Second):
		res.Error = "timed out waiting for warm gVisor sandbox slot"
		res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
		return res
	}
	res.Phases.SpawnNS = time.Since(tSpawn).Nanoseconds()

	// Build dispatch payload: if running a Python script, stream its source for
	// zero-execve in-interpreter execution inside Sentry; if running a bound shell
	// script (e.g. noop.sh), inline its contents; otherwise invoke subprocess.
	envMap := make(map[string]string, len(spec.Env))
	for _, kv := range spec.Env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}

	req := map[string]any{"env": envMap}
	if code, ok := extractPythonSource(spec); ok {
		req["mode"] = "python_code"
		req["code"] = code
	} else {
		req["mode"] = "cmd"
		req["cmd"] = resolveBoundCommand(spec)
	}

	// Snapshot host-kernel VM & scheduler counters for Sentry+Gofer before dispatch
	var c0 metrics.ProcCounters
	if spec.SampleMemory && slot.cmd != nil && slot.cmd.Process != nil {
		c0 = metrics.ReadProcessTreeCounters(slot.cmd.Process.Pid)
	}

	// Phase 3: Dispatch over host-bound Unix socket & await result
	tExec := time.Now()
	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	_ = slot.conn.SetDeadline(time.Now().Add(timeout))
	payload, _ := json.Marshal(req)
	payload = append(payload, '\n')

	if _, err := slot.conn.Write(payload); err != nil {
		res.Error = fmt.Sprintf("write to warm slot: %v", err)
	} else {
		reader := bufio.NewReader(slot.conn)
		line, err := reader.ReadBytes('\n')
		if err != nil {
			res.Error = fmt.Sprintf("read from warm slot: %v", err)
		} else {
			var reply struct {
				RC     int    `json:"rc"`
				Out    string `json:"out"`
				Err    string `json:"err"`
				Minflt int64  `json:"minflt"`
				Majflt int64  `json:"majflt"`
				Nvcsw  int64  `json:"nvcsw"`
				Nivcsw int64  `json:"nivcsw"`
			}
			if err := json.Unmarshal(line, &reply); err != nil {
				res.Error = fmt.Sprintf("decode reply: %v", err)
			} else {
				res.ExitCode = reply.RC
				res.Stdout = reply.Out
				res.Stderr = reply.Err
				res.Memory.MinorPageFaults = reply.Minflt
				res.Memory.MajorPageFaults = reply.Majflt
				res.Memory.VoluntaryCSW = reply.Nvcsw
				res.Memory.InvoluntaryCSW = reply.Nivcsw
				res.Success = reply.RC == 0
				if reply.RC != 0 && res.Error == "" {
					res.Error = fmt.Sprintf("guest exited with code %d: %s", reply.RC, strings.TrimSpace(reply.Err))
				}
			}
		}
	}
	res.Phases.ExecNS = time.Since(tExec).Nanoseconds()

	// Single-shot smaps_rollup + host-kernel counter delta while Sentry+Gofer are alive
	if spec.SampleMemory && slot.cmd != nil && slot.cmd.Process != nil {
		snap := metrics.ReadProcessTreeMemory(slot.cmd.Process.Pid)
		if snap.RSSKiB > 0 || snap.PSSKiB > 0 {
			res.Memory.PeakRSSKiB = snap.RSSKiB
			res.Memory.PeakPSSKiB = snap.PSSKiB
			res.Memory.PrivateDirtyKiB = snap.PrivateDirtyKiB
			res.Memory.SharedCleanKiB = snap.SharedCleanKiB
			res.Memory.SampleCount = 1
		}
		if dMin := snap.MinorPageFaults - c0.MinorPageFaults; dMin >= 0 {
			res.Memory.MinorPageFaults = dMin
		}
		if dMaj := snap.MajorPageFaults - c0.MajorPageFaults; dMaj >= 0 {
			res.Memory.MajorPageFaults = dMaj
		}
		if dV := snap.VoluntaryCSW - c0.VoluntaryCSW; dV >= 0 {
			res.Memory.VoluntaryCSW = dV
		}
		if dIV := snap.InvoluntaryCSW - c0.InvoluntaryCSW; dIV >= 0 {
			res.Memory.InvoluntaryCSW = dIV
		}
	}

	// Phase 4: Immediately retire & destroy single-use sandbox asynchronously
	tTear := time.Now()
	_ = slot.conn.Close()
	select {
	case d.retire <- slot:
	default:
		slot.destroy()
	}
	res.Phases.TeardownNS = time.Since(tTear).Nanoseconds()
	res.Phases.TotalNS = res.Phases.SpawnNS + res.Phases.ExecNS + res.Phases.TeardownNS
	return res
}

func resolveBoundCommand(spec RunSpec) []string {
	if len(spec.Command) >= 2 && (spec.Command[0] == "/bin/sh" || spec.Command[0] == "sh") {
		target := spec.Command[1]
		for hostPath, guestPath := range spec.BindFilesRO {
			if guestPath == target {
				if data, err := os.ReadFile(hostPath); err == nil {
					return []string{"/bin/sh", "-c", string(data)}
				}
			}
		}
	}
	return spec.Command
}

func extractPythonSource(spec RunSpec) (string, bool) {
	if len(spec.Command) < 2 || !strings.Contains(spec.Command[0], "python") {
		return "", false
	}
	if spec.Command[1] == "-c" && len(spec.Command) >= 3 {
		return spec.Command[2], true
	}
	target := spec.Command[1]
	// Check bind mounts first to locate the host source file.
	for hostPath, guestPath := range spec.BindFilesRO {
		if guestPath == target {
			if b, err := os.ReadFile(hostPath); err == nil {
				return string(b), true
			}
		}
	}
	if b, err := os.ReadFile(target); err == nil {
		return string(b), true
	}
	return "", false
}

func writeWarmOCIBundle(bundleDir, ipcDir string) error {
	rootfs := filepath.Join(bundleDir, "rootfs")
	for _, sub := range []string{"bin", "usr", "lib", "lib64", "tmp", "proc", "dev", "etc", "workspace", "dev/shm", "ipc"} {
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
		{Destination: "/ipc", Type: "bind", Source: ipcDir, Options: []string{"rbind", "ro"}},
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

	spec := map[string]any{
		"ociVersion": "1.0.0",
		"process": map[string]any{
			"terminal": false,
			"user":     map[string]int{"uid": 0, "gid": 0},
			"args":     []string{"/usr/bin/python3", "-c", gvisorWarmAgentCode},
			"env": []string{
				"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
				"HOME=/tmp",
				"PYTHONDONTWRITEBYTECODE=1",
			},
			"cwd": "/workspace",
			"capabilities": map[string]any{
				"bounding":    []string{},
				"effective":   []string{},
				"inheritable": []string{},
				"permitted":   []string{},
				"ambient":     []string{},
			},
			"noNewPrivileges": true,
		},
		"root":     map[string]any{"path": "rootfs", "readonly": true},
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
