package isolation

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bustamonica/micro-sandbox-bench/pkg/sandbox"
)

// ProbeResult represents a single adversarial isolation check.
type ProbeResult struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	Isolated bool   `json:"isolated"`
	Detail   string `json:"detail"`
}

// DriverAudit summarizes all isolation probes for one sandbox runtime.
type DriverAudit struct {
	Driver        string                `json:"driver"`
	IsolationTier sandbox.IsolationTier `json:"isolation_tier"`
	Available     bool                  `json:"available"`
	SkipReason    string                `json:"skip_reason,omitempty"`
	Passed        int                   `json:"passed"`
	Total         int                   `json:"total"`
	ScorePct      float64               `json:"score_pct"`
	Probes        []ProbeResult         `json:"probes,omitempty"`
	Error         string                `json:"error,omitempty"`
}

// MatrixReport holds the complete cross-runtime security audit.
type MatrixReport struct {
	GeneratedUTC string        `json:"generated_utc"`
	HostKernel   string        `json:"host_kernel"`
	HostName     string        `json:"host_hostname"`
	Audits       []DriverAudit `json:"audits"`
}

// RunSuite executes workloads/escape_probes.py inside each requested driver
// with live host canaries (file canary, /dev/shm canary, loopback TCP listener,
// and cross-sandbox peer canary) to verify real containment properties.
func RunSuite(ctx context.Context, drivers []sandbox.Driver, probeScriptPath string) (*MatrixReport, error) {
	absProbe, err := filepath.Abs(probeScriptPath)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(absProbe); err != nil {
		return nil, fmt.Errorf("probe script not found at %s: %w", absProbe, err)
	}

	// 1. Set up live host-side canaries.
	hostCanaryFile := fmt.Sprintf("/tmp/msb_host_canary_%d.txt", os.Getpid())
	if err := os.WriteFile(hostCanaryFile, []byte("HOST_SECRET_FILE_CANARY"), 0o644); err != nil {
		return nil, fmt.Errorf("write host canary: %w", err)
	}
	defer os.Remove(hostCanaryFile)

	shmCanaryFile := fmt.Sprintf("/dev/shm/msb_shm_canary_%d.txt", os.Getpid())
	_ = os.WriteFile(shmCanaryFile, []byte("HOST_SHM_SECRET_CANARY"), 0o644)
	defer os.Remove(shmCanaryFile)

	peerCanaryFile := fmt.Sprintf("/tmp/msb_peer_secret_%d.txt", os.Getpid())
	_ = os.WriteFile(peerCanaryFile, []byte("PEER_TENANT_SECRET"), 0o644)
	defer os.Remove(peerCanaryFile)

	// 2. Start a live loopback TCP canary server on 127.0.0.1:<port>.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen loopback canary: %w", err)
	}
	defer ln.Close()
	canaryPort := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HOST_LOOPBACK_CANARY_LEAKED"))
			_ = c.Close()
		}
	}()

	hostName, _ := os.Hostname()
	kernelRel := readKernelRelease()

	env := []string{
		"MSB_HOST_CANARY_FILE=" + hostCanaryFile,
		"MSB_HOST_SHM_CANARY=" + shmCanaryFile,
		fmt.Sprintf("MSB_HOST_CANARY_PORT=%d", canaryPort),
		"MSB_HOST_HOSTNAME=" + hostName,
		"MSB_PEER_CANARY_FILE=" + peerCanaryFile,
	}

	report := &MatrixReport{
		GeneratedUTC: time.Now().UTC().Format(time.RFC3339),
		HostKernel:   kernelRel,
		HostName:     hostName,
	}

	for _, drv := range drivers {
		caps := drv.Capabilities()
		audit := DriverAudit{
			Driver:        drv.Name(),
			IsolationTier: caps.IsolationTier,
			Available:     caps.Available,
		}
		if !caps.Available {
			audit.SkipReason = caps.Reason
			report.Audits = append(report.Audits, audit)
			continue
		}

		if err := drv.Prepare(ctx); err != nil {
			audit.Error = fmt.Sprintf("prepare failed: %v", err)
			report.Audits = append(report.Audits, audit)
			continue
		}

		guestProbe := "/workspace/escape_probes.py"
		cmd := []string{"/usr/bin/python3", guestProbe}
		binds := map[string]string{absProbe: guestProbe}
		switch drv.Name() {
		case "native":
			cmd = []string{"/usr/bin/python3", absProbe}
			binds = nil
		case "gvisor-snapshot":
			code, readErr := os.ReadFile(absProbe)
			if readErr != nil {
				audit.Error = fmt.Sprintf("read probe script: %v", readErr)
				report.Audits = append(report.Audits, audit)
				_ = drv.Cleanup()
				continue
			}
			cmd = []string{"/usr/bin/python3", "-c", string(code)}
			binds = nil
		}

		// Clean host check path before test
		_ = os.Remove("/usr/.msb_escape_test")

		res := drv.RunOnce(ctx, sandbox.RunSpec{
			RunID:       fmt.Sprintf("iso-%s-%d", drv.Name(), time.Now().UnixNano()),
			Command:     cmd,
			Env:         env,
			Timeout:     15 * time.Second,
			BindFilesRO: binds,
		})
		_ = drv.Cleanup()

		if !res.Success {
			audit.Error = fmt.Sprintf("probe execution failed: %s (stderr=%s)", res.Error, strings.TrimSpace(res.Stderr))
			report.Audits = append(report.Audits, audit)
			continue
		}

		var parsed struct {
			Probes []ProbeResult `json:"probes"`
		}
		if err := json.Unmarshal([]byte(extractJSON(res.Stdout)), &parsed); err != nil {
			audit.Error = fmt.Sprintf("parse probe JSON: %v (raw=%q)", err, res.Stdout)
			report.Audits = append(report.Audits, audit)
			continue
		}

		// Verify host-side rootfs wasn't mutated
		if _, err := os.Stat("/usr/.msb_escape_test"); err == nil {
			_ = os.Remove("/usr/.msb_escape_test")
			for i := range parsed.Probes {
				if parsed.Probes[i].Name == "rootfs_write_containment" {
					parsed.Probes[i].Isolated = false
					parsed.Probes[i].Detail = "LEAKED: file created directly on host /usr"
				}
			}
		}

		passed := 0
		for _, p := range parsed.Probes {
			if p.Isolated {
				passed++
			}
		}
		audit.Probes = parsed.Probes
		audit.Passed = passed
		audit.Total = len(parsed.Probes)
		if audit.Total > 0 {
			audit.ScorePct = 100.0 * float64(passed) / float64(audit.Total)
		}
		report.Audits = append(report.Audits, audit)
	}

	return report, nil
}

func extractJSON(s string) string {
	idx := strings.Index(s, "{")
	if idx < 0 {
		return s
	}
	return s[idx:]
}

func readKernelRelease() string {
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(data))
}
