package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bustamonica/micro-sandbox-bench/pkg/cow"
	"github.com/bustamonica/micro-sandbox-bench/pkg/metrics"
)

// FirecrackerMode selects cold microVM boot vs snapshot restore with CoW.
type FirecrackerMode string

const (
	FCModeCold     FirecrackerMode = "cold"
	FCModeSnapshot FirecrackerMode = "snapshot"
)

// FirecrackerConfig configures kernel, rootfs, snapshot paths, and UFFD paging.
type FirecrackerConfig struct {
	Mode            FirecrackerMode
	WorkDir         string
	BinaryPath      string
	KernelPath      string
	RootfsPath      string
	SnapshotState   string
	SnapshotMem     string
	VCPUCount       int
	MemSizeMiB      int
	EnableUFFD      bool
	UseJailer       bool
	VsockGuestPort  int
}

// FirecrackerDriver orchestrates Firecracker microVMs via its Unix-domain-socket
// HTTP REST API, supporting both cold boots and CoW snapshot restores (MAP_PRIVATE
// or userfaultfd lazy demand paging + FICLONE/sparse rootfs CoW cloning).
type FirecrackerDriver struct {
	cfg     FirecrackerConfig
	baseDir string
}

func NewFirecrackerDriver(cfg FirecrackerConfig) *FirecrackerDriver {
	if cfg.BinaryPath == "" {
		cfg.BinaryPath = "firecracker"
	}
	if cfg.KernelPath == "" {
		cfg.KernelPath = envOrDefault("MSB_FC_KERNEL", "/var/lib/micro-sandbox-bench/vmlinux")
	}
	if cfg.RootfsPath == "" {
		cfg.RootfsPath = envOrDefault("MSB_FC_ROOTFS", "/var/lib/micro-sandbox-bench/rootfs.ext4")
	}
	if cfg.SnapshotState == "" {
		cfg.SnapshotState = envOrDefault("MSB_FC_SNAP_STATE", "/var/lib/micro-sandbox-bench/vmstate.snap")
	}
	if cfg.SnapshotMem == "" {
		cfg.SnapshotMem = envOrDefault("MSB_FC_SNAP_MEM", "/var/lib/micro-sandbox-bench/mem.snap")
	}
	if cfg.VCPUCount <= 0 {
		cfg.VCPUCount = 1
	}
	if cfg.MemSizeMiB <= 0 {
		cfg.MemSizeMiB = 128
	}
	if cfg.VsockGuestPort <= 0 {
		cfg.VsockGuestPort = 5000
	}
	return &FirecrackerDriver{cfg: cfg}
}

func (d *FirecrackerDriver) Name() string {
	if d.cfg.Mode == FCModeSnapshot {
		return "firecracker-snapshot"
	}
	return "firecracker-cold"
}

func (d *FirecrackerDriver) Capabilities() Capabilities {
	caps := Capabilities{
		Name:          d.Name(),
		IsolationTier: TierMicroVM,
		SupportsCoW:   true,
		SupportsSnap:  d.cfg.Mode == FCModeSnapshot,
		RequiresKVM:   true,
	}

	bin, err := exec.LookPath(d.cfg.BinaryPath)
	if err != nil {
		caps.Available = false
		caps.Reason = "firecracker binary not found in PATH"
		return caps
	}

	out, err := exec.Command(bin, "--version").CombinedOutput()
	if err == nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(lines) > 0 {
			caps.BinaryVersion = strings.TrimSpace(lines[0])
		}
	}

	// Verify /dev/kvm is present and accessible (hardware virtualization required).
	kvmFile, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		caps.Available = false
		caps.Reason = fmt.Sprintf("/dev/kvm unavailable on this host (%v); run scripts/setup-firecracker.sh on a KVM-enabled host", err)
		return caps
	}
	kvmFile.Close()

	// Verify kernel and rootfs artifacts exist.
	if _, err := os.Stat(d.cfg.KernelPath); err != nil {
		caps.Available = false
		caps.Reason = fmt.Sprintf("kernel missing at %s; run scripts/setup-firecracker.sh", d.cfg.KernelPath)
		return caps
	}
	if _, err := os.Stat(d.cfg.RootfsPath); err != nil {
		caps.Available = false
		caps.Reason = fmt.Sprintf("rootfs missing at %s; run scripts/setup-firecracker.sh", d.cfg.RootfsPath)
		return caps
	}

	caps.Available = true
	return caps
}

func (d *FirecrackerDriver) Prepare(ctx context.Context) error {
	d.baseDir = filepath.Join(d.cfg.WorkDir, fmt.Sprintf("firecracker-%s-%d", d.cfg.Mode, os.Getpid()))
	if err := os.MkdirAll(d.baseDir, 0o755); err != nil {
		return err
	}

	if d.cfg.Mode != FCModeSnapshot {
		return nil
	}

	// If a pre-built snapshot pair already exists, reuse it directly.
	if fileExists(d.cfg.SnapshotState) && fileExists(d.cfg.SnapshotMem) {
		return nil
	}

	// Otherwise boot a warm base microVM, pause it, and create a full snapshot
	// with dirty page tracking enabled for subsequent diff/CoW restores.
	return d.createBaseSnapshot(ctx)
}

func (d *FirecrackerDriver) Cleanup() error {
	if d.baseDir != "" {
		return os.RemoveAll(d.baseDir)
	}
	return nil
}

func (d *FirecrackerDriver) RunOnce(ctx context.Context, spec RunSpec) RunResult {
	tStart := time.Now()
	res := RunResult{
		RunID:        spec.RunID,
		Driver:       d.Name(),
		TimestampUTC: tStart.UTC().Format(time.RFC3339Nano),
	}

	caps := d.Capabilities()
	if !caps.Available {
		res.Error = caps.Reason
		res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
		return res
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if spec.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
		defer cancel()
	}

	runDir := filepath.Join(d.baseDir, "runs", spec.RunID)
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		res.Error = err.Error()
		res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
		return res
	}
	defer func() {
		tTear := time.Now()
		_ = os.RemoveAll(runDir)
		res.Phases.TeardownNS += time.Since(tTear).Nanoseconds()
	}()

	// Phase 1: CoW rootfs clone (O(1) FICLONE reflink on XFS/Btrfs, sparse fallback on ext4)
	tPrep := time.Now()
	clonedRootfs := filepath.Join(runDir, "rootfs.ext4")
	cloneRes, err := cow.CloneFileCoW(d.cfg.RootfsPath, clonedRootfs)
	if err != nil {
		res.Error = fmt.Sprintf("cow rootfs clone: %v", err)
		res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
		return res
	}
	res.Phases.PrepareCoWNS = cloneRes.DurationNS
	_ = tPrep

	apiSock := filepath.Join(runDir, "firecracker.sock")
	vsockUDS := filepath.Join(runDir, "vsock.sock")

	// Optional UFFD demand-paging server for snapshot mode
	var uffdServer *UFFDPager
	uffdSock := filepath.Join(runDir, "uffd.sock")
	if d.cfg.Mode == FCModeSnapshot && d.cfg.EnableUFFD {
		pager, err := StartUFFDPager(uffdSock, d.cfg.SnapshotMem)
		if err != nil {
			res.Error = fmt.Sprintf("start uffd pager: %v", err)
			res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
			return res
		}
		uffdServer = pager
		defer uffdServer.Close()
	}

	// Phase 2: Spawn Firecracker VMM process and configure via Unix socket REST API
	tSpawn := time.Now()
	cmd := exec.CommandContext(runCtx, d.cfg.BinaryPath, "--api-sock", apiSock, "--id", sanitizeID(spec.RunID))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var fcStderr bytes.Buffer
	cmd.Stderr = &fcStderr

	if err := cmd.Start(); err != nil {
		res.Error = fmt.Sprintf("start firecracker: %v", err)
		res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
		return res
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	}()

	client := NewFirecrackerClient(apiSock)
	if err := client.WaitReady(runCtx, 2*time.Second); err != nil {
		res.Error = fmt.Sprintf("firecracker socket ready: %v (%s)", err, fcStderr.String())
		res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
		return res
	}

	if d.cfg.Mode == FCModeSnapshot {
		loadReq := SnapshotLoadRequest{
			SnapshotPath:        d.cfg.SnapshotState,
			EnableDiffSnapshots: true,
			ResumeVM:            true,
		}
		if uffdServer != nil {
			loadReq.MemBackend = &MemBackend{
				BackendType: "Uffd",
				BackendPath: uffdSock,
			}
		} else {
			loadReq.MemBackend = &MemBackend{
				BackendType: "File",
				BackendPath: d.cfg.SnapshotMem,
			}
		}
		if err := client.LoadSnapshot(runCtx, loadReq); err != nil {
			res.Error = fmt.Sprintf("load snapshot: %v", err)
			res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
			return res
		}
	} else {
		if err := client.ConfigureColdBoot(runCtx, ColdBootConfig{
			KernelPath: d.cfg.KernelPath,
			BootArgs:   "console=ttyS0 reboot=k panic=1 pci=off nomodules random.trust_cpu=on init=/sbin/sandbox-init",
			RootfsPath: clonedRootfs,
			VCPUCount:  d.cfg.VCPUCount,
			MemSizeMiB: d.cfg.MemSizeMiB,
			VsockUDS:   vsockUDS,
		}); err != nil {
			res.Error = fmt.Sprintf("configure cold boot: %v", err)
			res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
			return res
		}
		if err := client.InstanceStart(runCtx); err != nil {
			res.Error = fmt.Sprintf("InstanceStart: %v", err)
			res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
			return res
		}
	}
	res.Phases.SpawnNS = time.Since(tSpawn).Nanoseconds()

	var sampler *metrics.MemorySampler
	if spec.SampleMemory && cmd.Process != nil {
		sampler = metrics.StartMemorySampler(cmd.Process.Pid, 2*time.Millisecond)
	}

	// Phase 3: Dispatch workload to in-guest vsock agent and await response
	tExec := time.Now()
	stdout, stderr, exitCode, execErr := dispatchVsockCommand(runCtx, vsockUDS, d.cfg.VsockGuestPort, spec.Command, spec.Env)
	res.Phases.ExecNS = time.Since(tExec).Nanoseconds()

	if sampler != nil {
		res.Memory = sampler.Stop(nil)
	}

	res.Stdout = stdout
	res.Stderr = stderr
	res.ExitCode = exitCode
	if execErr != nil {
		res.Error = execErr.Error()
	} else {
		res.Success = exitCode == 0
	}

	res.Phases.TotalNS = time.Since(tStart).Nanoseconds()
	return res
}

func (d *FirecrackerDriver) createBaseSnapshot(ctx context.Context) error {
	snapDir := filepath.Join(d.baseDir, "base-snap")
	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		return err
	}
	apiSock := filepath.Join(snapDir, "fc-base.sock")
	vsockUDS := filepath.Join(snapDir, "vsock-base.sock")

	cmd := exec.CommandContext(ctx, d.cfg.BinaryPath, "--api-sock", apiSock)
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	client := NewFirecrackerClient(apiSock)
	if err := client.WaitReady(ctx, 2*time.Second); err != nil {
		return err
	}
	if err := client.ConfigureColdBoot(ctx, ColdBootConfig{
		KernelPath: d.cfg.KernelPath,
		BootArgs:   "console=ttyS0 reboot=k panic=1 pci=off nomodules random.trust_cpu=on init=/sbin/sandbox-init",
		RootfsPath: d.cfg.RootfsPath,
		VCPUCount:  d.cfg.VCPUCount,
		MemSizeMiB: d.cfg.MemSizeMiB,
		VsockUDS:   vsockUDS,
	}); err != nil {
		return err
	}
	if err := client.InstanceStart(ctx); err != nil {
		return err
	}

	// Allow guest init + Python runtime warm-up before pausing for snapshot.
	time.Sleep(400 * time.Millisecond)

	if err := client.PatchVMState(ctx, "Paused"); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(d.cfg.SnapshotState), 0o755); err != nil {
		return err
	}
	return client.CreateSnapshot(ctx, SnapshotCreateRequest{
		SnapshotType: "Full",
		SnapshotPath: d.cfg.SnapshotState,
		MemFilePath:  d.cfg.SnapshotMem,
	})
}

// --- Firecracker HTTP-over-Unix-Domain-Socket REST API Client ---

type FirecrackerClient struct {
	sockPath string
	http     *http.Client
}

func NewFirecrackerClient(sockPath string) *FirecrackerClient {
	return &FirecrackerClient{
		sockPath: sockPath,
		http: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
				},
			},
		},
	}
}

func (c *FirecrackerClient) WaitReady(ctx context.Context, maxWait time.Duration) error {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(c.sockPath); err == nil {
			conn, err := net.DialTimeout("unix", c.sockPath, 100*time.Millisecond)
			if err == nil {
				conn.Close()
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Millisecond):
		}
	}
	return fmt.Errorf("timed out waiting for firecracker API socket %s", c.sockPath)
}

type ColdBootConfig struct {
	KernelPath string
	BootArgs   string
	RootfsPath string
	VCPUCount  int
	MemSizeMiB int
	VsockUDS   string
}

type MemBackend struct {
	BackendType string `json:"backend_type"` // "File" or "Uffd"
	BackendPath string `json:"backend_path"`
}

type SnapshotCreateRequest struct {
	SnapshotType string `json:"snapshot_type"` // "Full" or "Diff"
	SnapshotPath string `json:"snapshot_path"`
	MemFilePath  string `json:"mem_file_path"`
}

type SnapshotLoadRequest struct {
	SnapshotPath        string      `json:"snapshot_path"`
	MemBackend          *MemBackend `json:"mem_backend"`
	EnableDiffSnapshots bool        `json:"enable_diff_snapshots"`
	ResumeVM            bool        `json:"resume_vm"`
}

func (c *FirecrackerClient) ConfigureColdBoot(ctx context.Context, cfg ColdBootConfig) error {
	if err := c.doJSON(ctx, http.MethodPut, "/boot-source", map[string]any{
		"kernel_image_path": cfg.KernelPath,
		"boot_args":         cfg.BootArgs,
	}); err != nil {
		return fmt.Errorf("PUT /boot-source: %w", err)
	}
	if err := c.doJSON(ctx, http.MethodPut, "/drives/rootfs", map[string]any{
		"drive_id":       "rootfs",
		"path_on_host":   cfg.RootfsPath,
		"is_root_device": true,
		"is_read_only":   false,
	}); err != nil {
		return fmt.Errorf("PUT /drives/rootfs: %w", err)
	}
	if err := c.doJSON(ctx, http.MethodPut, "/machine-config", map[string]any{
		"vcpu_count":        cfg.VCPUCount,
		"mem_size_mib":      cfg.MemSizeMiB,
		"smt":               false,
		"track_dirty_pages": true,
	}); err != nil {
		return fmt.Errorf("PUT /machine-config: %w", err)
	}
	if cfg.VsockUDS != "" {
		if err := c.doJSON(ctx, http.MethodPut, "/vsock", map[string]any{
			"vsock_id":  "vsock0",
			"guest_cid": 3,
			"uds_path":  cfg.VsockUDS,
		}); err != nil {
			return fmt.Errorf("PUT /vsock: %w", err)
		}
	}
	return nil
}

func (c *FirecrackerClient) InstanceStart(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPut, "/actions", map[string]string{
		"action_type": "InstanceStart",
	})
}

func (c *FirecrackerClient) PatchVMState(ctx context.Context, state string) error {
	return c.doJSON(ctx, http.MethodPatch, "/vm", map[string]string{
		"state": state,
	})
}

func (c *FirecrackerClient) CreateSnapshot(ctx context.Context, req SnapshotCreateRequest) error {
	return c.doJSON(ctx, http.MethodPut, "/snapshot/create", req)
}

func (c *FirecrackerClient) LoadSnapshot(ctx context.Context, req SnapshotLoadRequest) error {
	return c.doJSON(ctx, http.MethodPut, "/snapshot/load", req)
}

func (c *FirecrackerClient) doJSON(ctx context.Context, method, path string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

// dispatchVsockCommand speaks Firecracker's host-initiated vsock CONNECT protocol
// (`CONNECT <port>\n` -> `OK <local_port>\n`) to execute a command inside the guest agent.
func dispatchVsockCommand(ctx context.Context, udsPath string, guestPort int, command, env []string) (string, string, int, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(10 * time.Second)
	}

	var conn net.Conn
	var dialErr error
	for time.Now().Before(deadline) {
		conn, dialErr = net.DialTimeout("unix", udsPath, 200*time.Millisecond)
		if dialErr == nil {
			break
		}
		select {
		case <-ctx.Done():
			return "", "", -1, ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
	if dialErr != nil {
		return "", "", -1, fmt.Errorf("vsock dial %s: %w", udsPath, dialErr)
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)

	if _, err := fmt.Fprintf(conn, "CONNECT %d\n", guestPort); err != nil {
		return "", "", -1, err
	}
	ack := make([]byte, 64)
	n, err := conn.Read(ack)
	if err != nil || !strings.HasPrefix(string(ack[:n]), "OK") {
		return "", "", -1, fmt.Errorf("vsock handshake failed: %q (%v)", string(ack[:n]), err)
	}

	reqPayload, _ := json.Marshal(map[string]any{
		"command": command,
		"env":     env,
	})
	reqPayload = append(reqPayload, '\n')
	if _, err := conn.Write(reqPayload); err != nil {
		return "", "", -1, err
	}

	var resp struct {
		Stdout   string `json:"stdout"`
		Stderr   string `json:"stderr"`
		ExitCode int    `json:"exit_code"`
	}
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return "", "", -1, fmt.Errorf("decode guest response: %w", err)
	}
	return resp.Stdout, resp.Stderr, resp.ExitCode, nil
}

func envOrDefault(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}
