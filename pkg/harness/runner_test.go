package harness

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bustamonica/micro-sandbox-bench/pkg/sandbox"
)

func TestConcurrentHarnessNative(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "native.jsonl")

	rep, err := Run(context.Background(), sandbox.NewNativeDriver(), Config{
		DriverName:   "native",
		WorkloadName: "noop",
		Command:      []string{"/bin/echo", "ok"},
		TotalRuns:    12,
		Concurrency:  4,
		WarmupRuns:   2,
		Timeout:      5 * time.Second,
		SampleMemory: true,
		OutJSONL:     out,
	})
	if err != nil {
		t.Fatalf("harness.Run failed: %v", err)
	}
	if rep.Latency.SuccessCount != 12 || rep.Latency.ErrorCount != 0 {
		t.Fatalf("expected 12/12 ok, got %+v", rep.Latency)
	}
	if rep.Latency.P50MS <= 0 || rep.Latency.P99MS < rep.Latency.P50MS {
		t.Fatalf("invalid latency percentiles: %+v", rep.Latency)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("expected JSONL output file at %s", out)
	}
}
