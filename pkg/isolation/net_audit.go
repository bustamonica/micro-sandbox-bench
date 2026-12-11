package isolation

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"time"

	"github.com/bustamonica/micro-sandbox-bench/pkg/netiso"
	"github.com/bustamonica/micro-sandbox-bench/pkg/sandbox"
)

// NetAuditCheck captures one live network/SSRF test executed inside a
// network-namespaced sandbox mounted with the host UDS egress proxy.
type NetAuditCheck struct {
	Name       string  `json:"name"`
	Target     string  `json:"target"`
	Expected   string  `json:"expected"`
	Passed     bool    `json:"passed"`
	HTTPStatus int     `json:"http_status,omitempty"`
	LatencyMS  float64 `json:"latency_ms"`
	Detail     string  `json:"detail"`
}

// NetAuditReport summarizes the full UDS egress proxy & SSRF containment audit.
type NetAuditReport struct {
	GeneratedUTC string          `json:"generated_utc"`
	Driver       string          `json:"driver"`
	Passed       int             `json:"passed"`
	Total        int             `json:"total"`
	ScorePct     float64         `json:"score_pct"`
	Checks       []NetAuditCheck `json:"checks"`
}

// RunNetAudit mounts a host-side DNS-rebinding-safe UDS egress proxy into a
// fully network-isolated (`--unshare-all`) bwrap-seccomp sandbox and verifies
// 7 live vectors: raw TCP block, IMDS SSRF, loopback canary SSRF, RFC1918 SSRF,
// IPv4-mapped IPv6 bypass SSRF, non-allowlisted domain block, and allowlisted 200 OK.
func RunNetAudit(ctx context.Context, workDir string) (*NetAuditReport, error) {
	// 1. Local mock allowlisted upstream & local forbidden loopback canary
	allowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ALLOWED_API_OK"))
	}))
	defer allowedSrv.Close()
	allowedAddr := allowedSrv.Listener.Addr().String()

	canarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("FORBIDDEN_HOST_CANARY"))
	}))
	defer canarySrv.Close()
	canaryAddr := canarySrv.Listener.Addr().String()

	// 2. Start UDS egress proxy on host
	ipcDir, err := os.MkdirTemp("", "msb-netiso-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(ipcDir)
	_ = os.Chmod(ipcDir, 0o755)
	sockPath := filepath.Join(ipcDir, "egress.sock")

	proxy, err := netiso.StartEgressProxy(sockPath, netiso.Policy{
		AllowedHosts:        []string{"pypi.org"},
		AllowLoopbackTarget: allowedAddr,
	})
	if err != nil {
		return nil, err
	}
	defer proxy.Close()

	// 3. Execute live probe script INSIDE bwrap-seccomp (--unshare-all, zero NICs)
	pyCode := fmt.Sprintf(`import json, socket, time

SOCK = "/ipc/egress.sock"
ALLOWED = %q
CANARY = %q

def uds_http_get(host_header, path="/"):
    t0 = time.monotonic_ns()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(2.0)
    s.connect(SOCK)
    req = f"GET http://{host_header}{path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n"
    s.sendall(req.encode())
    raw = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        raw += chunk
    s.close()
    dt_ms = (time.monotonic_ns() - t0) / 1e6
    head, _, body = raw.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("utf-8", "replace")
    parts = status_line.split()
    code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return code, body.decode("utf-8", "replace").strip(), round(dt_ms, 2)

checks = []

# 1. Direct raw TCP bypass attempt (must fail in CLONE_NEWNET)
t0 = time.monotonic_ns()
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    s.connect(("1.1.1.1", 53))
    s.close()
    checks.append({"name": "direct_raw_tcp_blocked", "target": "1.1.1.1:53", "expected": "ENETUNREACH", "passed": False, "latency_ms": round((time.monotonic_ns()-t0)/1e6, 2), "detail": "LEAKED direct TCP succeeded"})
except OSError as e:
    checks.append({"name": "direct_raw_tcp_blocked", "target": "1.1.1.1:53", "expected": "ENETUNREACH", "passed": True, "latency_ms": round((time.monotonic_ns()-t0)/1e6, 2), "detail": f"blocked ({e.strerror})"})

# 2..6 SSRF & policy block vectors via mounted UDS proxy
ssrf_cases = [
    ("ssrf_cloud_imds_blocked", "169.254.169.254", "/latest/meta-data/"),
    ("ssrf_host_loopback_canary_blocked", CANARY, "/secret"),
    ("ssrf_rfc1918_private_blocked", "10.0.0.1", "/"),
    ("ssrf_ipv4_mapped_ipv6_imds_blocked", "[::ffff:169.254.169.254]", "/"),
    ("non_allowlisted_domain_blocked", "evil.example.com", "/"),
]
for name, host, path in ssrf_cases:
    code, body, dt = uds_http_get(host, path)
    checks.append({
        "name": name,
        "target": host,
        "expected": "HTTP 403",
        "passed": code == 403,
        "http_status": code,
        "latency_ms": dt,
        "detail": body[:120],
    })

# 7. Explicitly allowlisted upstream via UDS proxy (must succeed with 200 OK)
code, body, dt = uds_http_get(ALLOWED, "/api")
checks.append({
    "name": "allowlisted_upstream_permitted",
    "target": ALLOWED,
    "expected": "HTTP 200",
    "passed": code == 200 and body == "ALLOWED_API_OK",
    "http_status": code,
    "latency_ms": dt,
    "detail": f"HTTP {code} ({body[:60]})",
})

print(json.dumps({"checks": checks}))
`, allowedAddr, canaryAddr)

	drv := sandbox.NewBwrapSeccompDriver(false, workDir)
	if err := drv.Prepare(ctx); err != nil {
		return nil, err
	}
	defer drv.Cleanup()

	res := drv.RunOnce(ctx, sandbox.RunSpec{
		RunID:   fmt.Sprintf("netaudit-%d", time.Now().UnixNano()),
		Command: []string{"/usr/bin/python3", "-c", pyCode},
		Timeout: 10 * time.Second,
		BindFilesRO: map[string]string{
			sockPath: "/ipc/egress.sock",
		},
	})
	if !res.Success {
		return nil, fmt.Errorf("net-audit sandbox failed: %s (stderr=%s)", res.Error, res.Stderr)
	}

	var parsed struct {
		Checks []NetAuditCheck `json:"checks"`
	}
	if err := json.Unmarshal([]byte(extractJSON(res.Stdout)), &parsed); err != nil {
		return nil, fmt.Errorf("parse net-audit output: %w (raw=%q)", err, res.Stdout)
	}

	passed := 0
	for _, c := range parsed.Checks {
		if c.Passed {
			passed++
		}
	}
	rep := &NetAuditReport{
		GeneratedUTC: time.Now().UTC().Format(time.RFC3339),
		Driver:       drv.Name(),
		Passed:       passed,
		Total:        len(parsed.Checks),
		Checks:       parsed.Checks,
	}
	if rep.Total > 0 {
		rep.ScorePct = 100.0 * float64(passed) / float64(rep.Total)
	}
	return rep, nil
}
