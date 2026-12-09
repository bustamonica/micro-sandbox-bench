package cow

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestCloneFileCoW(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "base.img")
	dst := filepath.Join(dir, "clone.img")

	payload := bytes.Repeat([]byte("micro-sandbox-cow-block-"), 1024)
	if err := os.WriteFile(src, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := CloneFileCoW(src, dst)
	if err != nil {
		t.Fatalf("CloneFileCoW failed: %v", err)
	}
	if res.Strategy != StrategyReflink && res.Strategy != StrategySparse {
		t.Fatalf("unexpected strategy: %s", res.Strategy)
	}
	if res.DurationNS <= 0 {
		t.Fatalf("expected positive duration, got %d", res.DurationNS)
	}

	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatalf("cloned file content mismatch")
	}
}
