package metrics

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// MemorySample holds precise Linux process and cgroup memory accounting metrics.
// PSS (Proportional Set Size) is critical for CoW benchmarks because it splits
// shared read-only pages (glibc, libpython, CoW snapshots) proportionally across
// concurrent sandboxes, whereas RSS double-counts shared pages.
type MemorySample struct {
	PeakRSSKiB       int64 `json:"peak_rss_kib"`
	PeakPSSKiB       int64 `json:"peak_pss_kib"`
	PrivateDirtyKiB  int64 `json:"private_dirty_kib"`
	SharedCleanKiB   int64 `json:"shared_clean_kib"`
	CgroupPeakKiB    int64 `json:"cgroup_peak_kib,omitempty"`
	RusageMaxRSSKiB  int64 `json:"rusage_maxrss_kib"`
	MinorPageFaults  int64 `json:"minor_page_faults,omitempty"`
	MajorPageFaults  int64 `json:"major_page_faults,omitempty"`
	VoluntaryCSW     int64 `json:"voluntary_csw,omitempty"`
	InvoluntaryCSW   int64 `json:"involuntary_csw,omitempty"`
	SampleCount      int   `json:"sample_count"`
}

// PopulateRusage extracts kernel VM and scheduler counters (Maxrss, Minflt,
// Majflt, Nvcsw, Nivcsw) from a completed process's wait4(2) rusage struct,
// preserving higher process-tree totals when /proc polling observed grandchildren.
func PopulateRusage(sample *MemorySample, procState *os.ProcessState) {
	if sample == nil || procState == nil {
		return
	}
	if ru, ok := procState.SysUsage().(*syscall.Rusage); ok && ru != nil {
		sample.RusageMaxRSSKiB = ru.Maxrss
		if sample.PeakRSSKiB == 0 {
			sample.PeakRSSKiB = ru.Maxrss
		}
		if ru.Minflt > sample.MinorPageFaults {
			sample.MinorPageFaults = ru.Minflt
		}
		if ru.Majflt > sample.MajorPageFaults {
			sample.MajorPageFaults = ru.Majflt
		}
		if ru.Nvcsw > sample.VoluntaryCSW {
			sample.VoluntaryCSW = ru.Nvcsw
		}
		if ru.Nivcsw > sample.InvoluntaryCSW {
			sample.InvoluntaryCSW = ru.Nivcsw
		}
	}
}

// ProcMemSnapshot is a single point-in-time reading from /proc/<pid>/smaps_rollup
// plus host-kernel VM and scheduler counters.
type ProcMemSnapshot struct {
	RSSKiB          int64
	PSSKiB          int64
	PrivateDirtyKiB int64
	SharedCleanKiB  int64
	MinorPageFaults int64
	MajorPageFaults int64
	VoluntaryCSW    int64
	InvoluntaryCSW  int64
}

// ProcCounters holds host-kernel VM and scheduler counters for a process tree.
type ProcCounters struct {
	MinorPageFaults int64
	MajorPageFaults int64
	VoluntaryCSW    int64
	InvoluntaryCSW  int64
}

// ReadProcessTreeCounters reads /proc/<pid>/stat (minflt, majflt) and
// /proc/<pid>/task/*/status (voluntary/nonvoluntary context switches) across
// rootPID and all descendants without reading smaps_rollup.
func ReadProcessTreeCounters(rootPID int) ProcCounters {
	pids := collectDescendants(rootPID)
	var total ProcCounters
	for _, pid := range pids {
		minf, majf := readProcStatFaults(pid)
		total.MinorPageFaults += minf
		total.MajorPageFaults += majf
		vcsw, ivcsw := readProcTreeCSW(pid)
		total.VoluntaryCSW += vcsw
		total.InvoluntaryCSW += ivcsw
	}
	return total
}

func readProcStatFaults(pid int) (minflt, majflt int64) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0
	}
	s := string(data)
	rp := strings.LastIndexByte(s, ')')
	if rp < 0 || rp+2 >= len(s) {
		return 0, 0
	}
	fields := strings.Fields(s[rp+2:])
	// After ") ", fields[0]=state(3), [7]=minflt(10), [8]=cminflt(11), [9]=majflt(12), [10]=cmajflt(13)
	if len(fields) > 10 {
		f1, _ := strconv.ParseInt(fields[7], 10, 64)
		f2, _ := strconv.ParseInt(fields[8], 10, 64)
		m1, _ := strconv.ParseInt(fields[9], 10, 64)
		m2, _ := strconv.ParseInt(fields[10], 10, 64)
		return f1 + f2, m1 + m2
	}
	return 0, 0
}

func readProcTreeCSW(pid int) (vcsw, ivcsw int64) {
	matches, err := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/status", pid))
	if err != nil || len(matches) == 0 {
		matches = []string{fmt.Sprintf("/proc/%d/status", pid)}
	}
	for _, m := range matches {
		f, err := os.Open(m)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "voluntary_ctxt_switches:") {
				if fields := strings.Fields(line); len(fields) >= 2 {
					v, _ := strconv.ParseInt(fields[1], 10, 64)
					vcsw += v
				}
			} else if strings.HasPrefix(line, "nonvoluntary_ctxt_switches:") {
				if fields := strings.Fields(line); len(fields) >= 2 {
					v, _ := strconv.ParseInt(fields[1], 10, 64)
					ivcsw += v
				}
			}
		}
		_ = f.Close()
	}
	return vcsw, ivcsw
}

// ReadSmapsRollup parses /proc/<pid>/smaps_rollup (Linux 4.14+).
func ReadSmapsRollup(pid int) (ProcMemSnapshot, error) {
	path := fmt.Sprintf("/proc/%d/smaps_rollup", pid)
	f, err := os.Open(path)
	if err != nil {
		return ProcMemSnapshot{}, err
	}
	defer f.Close()

	var snap ProcMemSnapshot
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "Rss:":
			snap.RSSKiB = val
		case "Pss:":
			snap.PSSKiB = val
		case "Private_Dirty:":
			snap.PrivateDirtyKiB = val
		case "Shared_Clean:":
			snap.SharedCleanKiB = val
		}
	}
	return snap, sc.Err()
}

// ReadProcessTreeMemory aggregates smaps_rollup across rootPID and all of its
// descendant processes so multi-process runtimes (bwrap + child, runsc + Sentry
// + Gofer + guest) are accounted accurately.
func ReadProcessTreeMemory(rootPID int) ProcMemSnapshot {
	pids := collectDescendants(rootPID)
	var total ProcMemSnapshot
	for _, pid := range pids {
		if s, err := ReadSmapsRollup(pid); err == nil {
			total.RSSKiB += s.RSSKiB
			total.PSSKiB += s.PSSKiB
			total.PrivateDirtyKiB += s.PrivateDirtyKiB
			total.SharedCleanKiB += s.SharedCleanKiB
		}
		minf, majf := readProcStatFaults(pid)
		total.MinorPageFaults += minf
		total.MajorPageFaults += majf
		vcsw, ivcsw := readProcTreeCSW(pid)
		total.VoluntaryCSW += vcsw
		total.InvoluntaryCSW += ivcsw
	}
	return total
}

func collectDescendants(rootPID int) []int {
	visited := map[int]bool{rootPID: true}
	queue := []int{rootPID}
	result := []int{rootPID}

	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]

		// /proc/<pid>/task/*/children lists direct child PIDs quickly without
		// scanning all of /proc.
		pattern := fmt.Sprintf("/proc/%d/task/*/children", pid)
		matches, _ := filepath.Glob(pattern)
		for _, m := range matches {
			data, err := os.ReadFile(m)
			if err != nil {
				continue
			}
			for _, field := range strings.Fields(string(data)) {
				child, err := strconv.Atoi(field)
				if err != nil || visited[child] {
					continue
				}
				visited[child] = true
				result = append(result, child)
				queue = append(queue, child)
			}
		}
	}
	return result
}

// MemorySampler polls /proc/<pid> process-tree smaps_rollup at a tight interval
// while a sandbox runs, capturing peak RSS, PSS, Private_Dirty, and Shared_Clean.
type MemorySampler struct {
	pid      int
	interval time.Duration
	mu       sync.Mutex
	sample   MemorySample
	cancel   context.CancelFunc
	done     chan struct{}
}

// StartMemorySampler launches a background sampler for rootPID.
func StartMemorySampler(rootPID int, interval time.Duration) *MemorySampler {
	if interval <= 0 {
		interval = 2 * time.Millisecond
	}
	ctx, cancel := context.WithCancel(context.Background())
	ms := &MemorySampler{
		pid:      rootPID,
		interval: interval,
		cancel:   cancel,
		done:     make(chan struct{}),
	}
	go ms.loop(ctx)
	return ms
}

func (ms *MemorySampler) loop(ctx context.Context) {
	defer close(ms.done)
	ms.recordOnce()
	ticker := time.NewTicker(ms.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			ms.recordOnce()
		}
	}
}

func (ms *MemorySampler) recordOnce() {
	snap := ReadProcessTreeMemory(ms.pid)
	if snap.RSSKiB == 0 && snap.PSSKiB == 0 {
		return
	}
	ms.mu.Lock()
	ms.sample.SampleCount++
	if snap.RSSKiB > ms.sample.PeakRSSKiB {
		ms.sample.PeakRSSKiB = snap.RSSKiB
	}
	if snap.PSSKiB > ms.sample.PeakPSSKiB {
		ms.sample.PeakPSSKiB = snap.PSSKiB
	}
	if snap.PrivateDirtyKiB > ms.sample.PrivateDirtyKiB {
		ms.sample.PrivateDirtyKiB = snap.PrivateDirtyKiB
	}
	if snap.SharedCleanKiB > ms.sample.SharedCleanKiB {
		ms.sample.SharedCleanKiB = snap.SharedCleanKiB
	}
	if snap.MinorPageFaults > ms.sample.MinorPageFaults {
		ms.sample.MinorPageFaults = snap.MinorPageFaults
	}
	if snap.MajorPageFaults > ms.sample.MajorPageFaults {
		ms.sample.MajorPageFaults = snap.MajorPageFaults
	}
	if snap.VoluntaryCSW > ms.sample.VoluntaryCSW {
		ms.sample.VoluntaryCSW = snap.VoluntaryCSW
	}
	if snap.InvoluntaryCSW > ms.sample.InvoluntaryCSW {
		ms.sample.InvoluntaryCSW = snap.InvoluntaryCSW
	}
	ms.mu.Unlock()
}

// Stop halts polling and returns the aggregated peak MemorySample, merging
// ProcessState.SysUsage().(*syscall.Rusage).Maxrss when available.
func (ms *MemorySampler) Stop(procState *os.ProcessState) MemorySample {
	ms.cancel()
	<-ms.done
	ms.mu.Lock()
	out := ms.sample
	ms.mu.Unlock()

	PopulateRusage(&out, procState)
	return out
}

// ReadCgroupMemoryPeak reads cgroup v2 memory.peak (bytes -> KiB) for a given
// cgroup directory path if accessible.
func ReadCgroupMemoryPeak(cgroupDir string) (int64, error) {
	data, err := os.ReadFile(filepath.Join(cgroupDir, "memory.peak"))
	if err != nil {
		return 0, err
	}
	b, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, err
	}
	return b / 1024, nil
}
