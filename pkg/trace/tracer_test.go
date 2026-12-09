package trace

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/bustamonica/micro-sandbox-bench/pkg/sandbox"
)

func TestParseStraceSummary(t *testing.T) {
	sample := `% time     seconds  usecs/call     calls    errors syscall
------ ----------- ----------- --------- --------- ----------------
 42.10    0.012630          63       200        12 openat
 28.40    0.008520         426        20           clone3
 15.00    0.004500          15       300           mmap
------ ----------- ----------- --------- --------- ----------------
100.00    0.030000                   520        12 total
`
	entries, totalCalls, totalSec := ParseStraceSummary(sample)
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries, got %d", len(entries))
	}
	if entries[0].Syscall != "openat" || entries[0].Calls != 200 || entries[0].Errors != 12 {
		t.Fatalf("unexpected first entry: %+v", entries[0])
	}
	if totalCalls != 520 || totalSec != 0.03 {
		t.Fatalf("unexpected totals: calls=%d sec=%f", totalCalls, totalSec)
	}
}

func TestExportPerfettoTrace(t *testing.T) {
	dir := t.TempDir()
	jsonl := filepath.Join(dir, "runs.jsonl")
	out := filepath.Join(dir, "trace.json")

	r := sandbox.RunResult{
		RunID:    "r00001-w00",
		Driver:   "bwrap",
		WorkerID: 0,
		Success:  true,
		Phases: sandbox.PhaseTimings{
			PrepareCoWNS:  500_000,
			SpawnNS:       1_200_000,
			ExecNS:        18_000_000,
			TeardownNS:    400_000,
			TotalNS:       20_100_000,
			StartOffsetNS: 1_000_000,
		},
	}
	b, _ := json.Marshal(r)
	if err := os.WriteFile(jsonl, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}

	n, err := ExportPerfettoTrace(jsonl, out)
	if err != nil {
		t.Fatalf("ExportPerfettoTrace: %v", err)
	}
	if n != 4 {
		t.Fatalf("expected 4 phase span events, got %d", n)
	}

	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		TraceEvents []ChromeTraceEvent `json:"traceEvents"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.TraceEvents) != 4 || parsed.TraceEvents[0].Name != "prepare_cow" {
		t.Fatalf("unexpected trace events: %+v", parsed.TraceEvents)
	}
}
