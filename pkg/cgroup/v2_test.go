package cgroup

import (
	"fmt"
	"os"
	"testing"
)

func TestCgroupV2LifecycleWhenRoot(t *testing.T) {
	if !Available() {
		t.Skip("cgroup v2 leaf creation requires root privileges")
	}

	leaf, err := CreateLeaf(fmt.Sprintf("test-%d", os.Getpid()), Limits{
		MemoryMaxBytes: 64 << 20,
		DisableSwap:    true,
		PidsMax:        32,
		CPUQuotaUS:     50000,
		CPUPeriodUS:    100000,
	})
	if err != nil {
		t.Fatalf("CreateLeaf: %v", err)
	}
	defer func() {
		if err := leaf.Destroy(); err != nil {
			t.Errorf("Destroy: %v", err)
		}
	}()

	st := leaf.ReadStats()
	if st.MemoryOOMKills != 0 || st.PidsMaxEvents != 0 {
		t.Fatalf("expected clean initial counters, got %+v", st)
	}
}
