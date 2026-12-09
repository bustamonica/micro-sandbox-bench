package cgroup

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const DefaultRoot = "/sys/fs/cgroup"

// Limits defines cgroup v2 resource ceilings enforced on a micro-sandbox leaf.
type Limits struct {
	MemoryMaxBytes int64  // e.g. 64<<20 (64 MiB); 0 = unlimited
	SwapMaxBytes   int64  // 0 with DisableSwap=true writes "0" to memory.swap.max
	DisableSwap    bool
	PidsMax        int64  // e.g. 32; 0 = unlimited
	CPUQuotaUS     int64  // e.g. 50000 (0.5 vCPU per 100ms period); 0 = unlimited
	CPUPeriodUS    int64  // default 100000 (100ms)
}

// Stats captures post-run kernel enforcement telemetry from cgroup v2 counters.
type Stats struct {
	MemoryPeakBytes  int64 `json:"memory_peak_bytes"`
	MemoryOOMKills   int64 `json:"memory_oom_kills"`
	MemoryOOMEvents  int64 `json:"memory_oom_events"`
	PidsMaxEvents    int64 `json:"pids_max_events"`
	CPUThrottledNr   int64 `json:"cpu_throttled_nr"`
	CPUThrottledUS   int64 `json:"cpu_throttled_usec"`
	CPUUsageUS       int64 `json:"cpu_usage_usec"`
}

// Leaf represents an active cgroup v2 directory for one sandbox.
type Leaf struct {
	Path string
}

// Available reports whether cgroup v2 unified hierarchy is writable by this process.
func Available() bool {
	if _, err := os.Stat(filepath.Join(DefaultRoot, "cgroup.controllers")); err != nil {
		return false
	}
	return os.Geteuid() == 0
}

// CreateLeaf creates a cgroup v2 leaf directory under /sys/fs/cgroup/msb-<name>
// and programs memory, pids, and cpu limits.
func CreateLeaf(name string, lim Limits) (*Leaf, error) {
	// Ensure controllers are delegated on root subtree_control (best effort).
	_ = os.WriteFile(filepath.Join(DefaultRoot, "cgroup.subtree_control"), []byte("+memory +pids +cpu"), 0o644)

	dir := filepath.Join(DefaultRoot, "msb-"+name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir cgroup %s: %w", dir, err)
	}

	leaf := &Leaf{Path: dir}

	if lim.MemoryMaxBytes > 0 {
		if err := leaf.write("memory.max", strconv.FormatInt(lim.MemoryMaxBytes, 10)); err != nil {
			_ = leaf.Destroy()
			return nil, fmt.Errorf("set memory.max: %w", err)
		}
	}
	if lim.DisableSwap {
		// Best effort: some container kernels omit swap accounting.
		_ = leaf.write("memory.swap.max", strconv.FormatInt(lim.SwapMaxBytes, 10))
	}
	if lim.PidsMax > 0 {
		if err := leaf.write("pids.max", strconv.FormatInt(lim.PidsMax, 10)); err != nil {
			_ = leaf.Destroy()
			return nil, fmt.Errorf("set pids.max: %w", err)
		}
	}
	if lim.CPUQuotaUS > 0 {
		period := lim.CPUPeriodUS
		if period <= 0 {
			period = 100000
		}
		if err := leaf.write("cpu.max", fmt.Sprintf("%d %d", lim.CPUQuotaUS, period)); err != nil {
			_ = leaf.Destroy()
			return nil, fmt.Errorf("set cpu.max: %w", err)
		}
	}

	return leaf, nil
}

// OpenFD opens a directory file descriptor to the cgroup v2 leaf for atomic
// process placement via clone3(CLONE_INTO_CGROUP) (SysProcAttr.UseCgroupFD).
func (l *Leaf) OpenFD() (*os.File, error) {
	return os.Open(l.Path)
}

// AddPID moves pid into this cgroup leaf.
func (l *Leaf) AddPID(pid int) error {
	return l.write("cgroup.procs", strconv.Itoa(pid))
}

// KillAll atomically terminates every process in the cgroup leaf via cgroup.kill (Linux 5.14+).
func (l *Leaf) KillAll() error {
	return l.write("cgroup.kill", "1")
}

// ReadStats parses memory.peak, memory.events, pids.events, and cpu.stat.
func (l *Leaf) ReadStats() Stats {
	var st Stats
	if v, err := l.readInt("memory.peak"); err == nil {
		st.MemoryPeakBytes = v
	}
	memEv := l.readKV("memory.events")
	st.MemoryOOMKills = memEv["oom_kill"]
	st.MemoryOOMEvents = memEv["oom"]

	pidsEv := l.readKV("pids.events")
	st.PidsMaxEvents = pidsEv["max"]

	cpuSt := l.readKV("cpu.stat")
	st.CPUThrottledNr = cpuSt["nr_throttled"]
	st.CPUThrottledUS = cpuSt["throttled_usec"]
	st.CPUUsageUS = cpuSt["usage_usec"]
	return st
}

// Destroy terminates remaining processes in the leaf and removes the cgroup directory.
func (l *Leaf) Destroy() error {
	_ = l.KillAll()
	// Give the kernel a few milliseconds to drain exiting tasks before rmdir.
	var lastErr error
	for i := 0; i < 25; i++ {
		if err := os.Remove(l.Path); err == nil || os.IsNotExist(err) {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(10 * time.Millisecond)
	}
	return lastErr
}

func (l *Leaf) write(file, val string) error {
	return os.WriteFile(filepath.Join(l.Path, file), []byte(val), 0o644)
}

func (l *Leaf) readInt(file string) (int64, error) {
	b, err := os.ReadFile(filepath.Join(l.Path, file))
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
}

func (l *Leaf) readKV(file string) map[string]int64 {
	out := make(map[string]int64)
	f, err := os.Open(filepath.Join(l.Path, file))
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 {
			if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
				out[fields[0]] = v
			}
		}
	}
	return out
}
