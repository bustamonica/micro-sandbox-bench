package trace

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bustamonica/micro-sandbox-bench/pkg/sandbox"
)

// ChromeTraceEvent follows the Chromium Trace Event Format specification so
// 1,000-run bottleneck timelines can be opened directly in Perfetto UI
// (https://ui.perfetto.dev) or chrome://tracing.
type ChromeTraceEvent struct {
	Name string         `json:"name"`
	Cat  string         `json:"cat"`
	Ph   string         `json:"ph"`  // "X" = complete event
	Ts   float64        `json:"ts"`  // microseconds since epoch
	Dur  float64        `json:"dur"` // duration in microseconds
	Pid  int            `json:"pid"`
	Tid  int            `json:"tid"`
	Args map[string]any `json:"args,omitempty"`
}

// ExportPerfettoTrace reads a raw JSONL benchmark log and emits a Perfetto /
// Chrome Trace Event JSON file showing per-worker prepare_cow, spawn, exec, and
// teardown spans across all concurrent runs.
func ExportPerfettoTrace(jsonlPath, outTracePath string) (int, error) {
	f, err := os.Open(jsonlPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	events := make([]ChromeTraceEvent, 0, 4096)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)

	for sc.Scan() {
		var r sandbox.RunResult
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			continue
		}
		cursorUS := float64(r.Phases.StartOffsetNS) / 1000.0
		addPhase := func(name string, durNS int64) {
			if durNS <= 0 {
				return
			}
			durUS := float64(durNS) / 1000.0
			events = append(events, ChromeTraceEvent{
				Name: name,
				Cat:  r.Driver,
				Ph:   "X",
				Ts:   cursorUS,
				Dur:  durUS,
				Pid:  1,
				Tid:  r.WorkerID + 1,
				Args: map[string]any{
					"run_id":       r.RunID,
					"success":      r.Success,
					"peak_pss_kib": r.Memory.PeakPSSKiB,
					"peak_rss_kib": r.Memory.PeakRSSKiB,
				},
			})
			cursorUS += durUS
		}

		addPhase("prepare_cow", r.Phases.PrepareCoWNS)
		addPhase("spawn", r.Phases.SpawnNS)
		addPhase("exec", r.Phases.ExecNS)
		addPhase("teardown", r.Phases.TeardownNS)
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}

	if err := os.MkdirAll(filepath.Dir(outTracePath), 0o755); err != nil {
		return 0, err
	}
	payload := map[string]any{
		"traceEvents":     events,
		"displayTimeUnit": "ms",
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(outTracePath, data, 0o644); err != nil {
		return 0, err
	}
	return len(events), nil
}

// SyscallEntry is one parsed row from `strace -f -T -c`.
type SyscallEntry struct {
	Syscall     string  `json:"syscall"`
	PctTime     float64 `json:"pct_time"`
	Seconds     float64 `json:"seconds"`
	UsecPerCall int64   `json:"usec_per_call"`
	Calls       int64   `json:"calls"`
	Errors      int64   `json:"errors"`
}

// SyscallProfile aggregates strace kernel syscall hotspots for one runtime.
type SyscallProfile struct {
	Driver       string         `json:"driver"`
	Command      string         `json:"command"`
	WallMS       float64        `json:"wall_ms"`
	TotalCalls   int64          `json:"total_calls"`
	TotalSeconds float64        `json:"total_seconds"`
	TopSyscalls  []SyscallEntry `json:"top_syscalls"`
	Error        string         `json:"error,omitempty"`
}

// ProfileSyscalls runs `strace -f -c -S time` around a representative sandbox
// invocation to attribute kernel-level startup & teardown bottlenecks.
func ProfileSyscalls(ctx context.Context, driverName string, argv []string) SyscallProfile {
	prof := SyscallProfile{
		Driver:  driverName,
		Command: strings.Join(argv, " "),
	}
	if _, err := exec.LookPath("strace"); err != nil {
		prof.Error = "strace binary not installed"
		return prof
	}

	tmpOut, err := os.CreateTemp("", "msb-strace-*.txt")
	if err != nil {
		prof.Error = err.Error()
		return prof
	}
	outPath := tmpOut.Name()
	tmpOut.Close()
	defer os.Remove(outPath)

	args := append([]string{"-f", "-c", "-S", "time", "-o", outPath, "--"}, argv...)
	cmd := exec.CommandContext(ctx, "strace", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	t0 := time.Now()
	_ = cmd.Run()
	prof.WallMS = float64(time.Since(t0).Nanoseconds()) / 1e6

	raw, err := os.ReadFile(outPath)
	if err != nil {
		prof.Error = err.Error()
		return prof
	}

	entries, totalCalls, totalSec := ParseStraceSummary(string(raw))
	prof.TopSyscalls = entries
	prof.TotalCalls = totalCalls
	prof.TotalSeconds = totalSec
	return prof
}

var straceLineRe = regexp.MustCompile(`^\s*([0-9]+\.[0-9]+)\s+([0-9]+\.[0-9]+)\s+([0-9]+)\s+([0-9]+)(?:\s+([0-9]+))?\s+([A-Za-z0-9_]+)\s*$`)

// ParseStraceSummary parses `strace -c` summary tables cleanly, handling both
// per-syscall rows (with optional errors column) and the `total` row (which
// omits the usecs/call column).
func ParseStraceSummary(text string) ([]SyscallEntry, int64, float64) {
	var entries []SyscallEntry
	var totalCalls int64
	var totalSec float64

	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "%") || strings.HasPrefix(line, "-") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[len(fields)-1] == "total" {
			totalSec, _ = strconv.ParseFloat(fields[1], 64)
			continue
		}
		m := straceLineRe.FindStringSubmatch(line)
		if len(m) == 0 {
			continue
		}
		name := m[6]
		pct, _ := strconv.ParseFloat(m[1], 64)
		sec, _ := strconv.ParseFloat(m[2], 64)
		usec, _ := strconv.ParseInt(m[3], 10, 64)
		calls, _ := strconv.ParseInt(m[4], 10, 64)
		var errs int64
		if m[5] != "" {
			errs, _ = strconv.ParseInt(m[5], 10, 64)
		}
		totalCalls += calls
		entries = append(entries, SyscallEntry{
			Syscall:     name,
			PctTime:     pct,
			Seconds:     sec,
			UsecPerCall: usec,
			Calls:       calls,
			Errors:      errs,
		})
	}
	return entries, totalCalls, totalSec
}
