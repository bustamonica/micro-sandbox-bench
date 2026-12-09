package metrics

import (
	"math"
	"os"
	"testing"
)

func TestComputeLatencySummary(t *testing.T) {
	// 1..100 ms in nanoseconds
	vals := make([]int64, 100)
	for i := 0; i < 100; i++ {
		vals[i] = int64(i+1) * 1_000_000
	}
	s := ComputeLatencySummary(vals, 2, 10.0)
	if s.Count != 102 || s.SuccessCount != 100 || s.ErrorCount != 2 {
		t.Fatalf("unexpected counts: %+v", s)
	}
	if math.Abs(s.P50MS-50.5) > 0.01 {
		t.Fatalf("expected p50=50.5, got %.3f", s.P50MS)
	}
	if math.Abs(s.P99MS-99.01) > 0.05 {
		t.Fatalf("expected p99~=99.01, got %.3f", s.P99MS)
	}
	if math.Abs(s.ThroughputRPS-10.0) > 0.001 {
		t.Fatalf("expected rps=10.0, got %.3f", s.ThroughputRPS)
	}
}

func TestReadSmapsRollupSelf(t *testing.T) {
	snap, err := ReadSmapsRollup(os.Getpid())
	if err != nil {
		t.Fatalf("ReadSmapsRollup(self): %v", err)
	}
	if snap.RSSKiB <= 0 || snap.PSSKiB <= 0 {
		t.Fatalf("expected positive RSS and PSS, got %+v", snap)
	}
	if snap.PSSKiB > snap.RSSKiB+64 {
		t.Fatalf("PSS (%d) unexpectedly exceeded RSS (%d)", snap.PSSKiB, snap.RSSKiB)
	}
}
