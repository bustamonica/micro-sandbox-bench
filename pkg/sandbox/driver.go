package sandbox

import (
	"context"
	"fmt"
	"time"

	"github.com/bustamonica/micro-sandbox-bench/pkg/metrics"
)

// IsolationTier describes the primary kernel/hypervisor isolation boundary.
type IsolationTier string

const (
	TierNone        IsolationTier = "none (host process)"
	TierNamespaces  IsolationTier = "Linux namespaces + seccomp-bpf"
	TierUserKernel  IsolationTier = "user-space kernel (gVisor Sentry + Gofer)"
	TierMicroVM     IsolationTier = "KVM hardware virtualization (Firecracker microVM)"
)

// Capabilities summarizes runtime availability and isolation features on this host.
type Capabilities struct {
	Name          string        `json:"name"`
	Available     bool          `json:"available"`
	Reason        string        `json:"reason,omitempty"`
	BinaryVersion string        `json:"binary_version,omitempty"`
	IsolationTier IsolationTier `json:"isolation_tier"`
	SupportsCoW   bool          `json:"supports_cow"`
	SupportsSnap  bool          `json:"supports_snapshot"`
	RequiresKVM   bool          `json:"requires_kvm"`
}

// RunSpec defines a single sandboxed code-execution request.
type RunSpec struct {
	RunID         string
	Command       []string
	Env           []string
	WorkDir       string
	Timeout       time.Duration
	SampleMemory  bool
	MemoryLimitMB int
	BindFilesRO   map[string]string // hostPath -> guestPath
	TraceSyscalls bool
}

// PhaseTimings breaks down end-to-end sandbox execution into distinct
// lifecycle spans (in nanoseconds) for bottleneck attribution.
type PhaseTimings struct {
	PrepareCoWNS  int64 `json:"prepare_cow_ns"`
	SpawnNS       int64 `json:"spawn_ns"`
	ExecNS        int64 `json:"exec_ns"`
	TeardownNS    int64 `json:"teardown_ns"`
	TotalNS       int64 `json:"total_ns"`
	StartOffsetNS int64 `json:"start_offset_ns,omitempty"` // relative to benchmark epoch
}

// RunResult captures every metric from a single sandboxed invocation.
type RunResult struct {
	RunID        string               `json:"run_id"`
	Driver       string               `json:"driver"`
	Workload     string               `json:"workload"`
	WorkerID     int                  `json:"worker_id"`
	Concurrency  int                  `json:"concurrency"`
	Success      bool                 `json:"success"`
	ExitCode     int                  `json:"exit_code"`
	Error        string               `json:"error,omitempty"`
	Stdout       string               `json:"stdout,omitempty"`
	Stderr       string               `json:"stderr,omitempty"`
	Phases       PhaseTimings         `json:"phases"`
	Memory       metrics.MemorySample `json:"memory"`
	CoWDirtyBytes int64               `json:"cow_dirty_bytes,omitempty"`
	TimestampUTC string               `json:"timestamp_utc"`
}

// Driver is the pluggable interface implemented by every micro-sandbox runtime
// (native, bubblewrap, bubblewrap-cow, gVisor, gVisor-snapshot, Firecracker).
type Driver interface {
	Name() string
	Capabilities() Capabilities
	// Prepare initializes shared read-only fixtures or warm base snapshots once
	// before a benchmark sweep begins.
	Prepare(ctx context.Context) error
	// RunOnce executes a single isolated sandbox lifecycle from cold/snapshot
	// start through payload completion and teardown.
	RunOnce(ctx context.Context, spec RunSpec) RunResult
	// Cleanup tears down shared base snapshots and temporary directories.
	Cleanup() error
}

// Registry maps driver names to constructors.
type Registry struct {
	drivers map[string]Driver
}

// NewDefaultRegistry returns all built-in sandbox drivers.
func NewDefaultRegistry(workDir string) *Registry {
	r := &Registry{drivers: make(map[string]Driver)}
	all := []Driver{
		NewNativeDriver(),
		NewBwrapDriver(false, workDir),
		NewBwrapSeccompDriver(false, workDir),
		NewBwrapDriver(true, workDir),
		NewBwrapSeccompDriver(true, workDir),
		NewBwrapSeccompCoWPoolDriver(workDir),
		NewGVisorDriver(GVisorModeCold, workDir),
		NewGVisorDriver(GVisorModeSnapshot, workDir),
		NewGVisorWarmPoolDriver(workDir, 32, 4),
		NewFirecrackerDriver(FirecrackerConfig{Mode: FCModeCold, WorkDir: workDir}),
		NewFirecrackerDriver(FirecrackerConfig{Mode: FCModeSnapshot, WorkDir: workDir, EnableUFFD: true}),
	}
	for _, d := range all {
		r.drivers[d.Name()] = d
	}
	return r
}

func (r *Registry) Get(name string) (Driver, error) {
	d, ok := r.drivers[name]
	if !ok {
		return nil, fmt.Errorf("unknown driver %q (available: %v)", name, r.Names())
	}
	return d, nil
}

func (r *Registry) Names() []string {
	return []string{
		"native",
		"bwrap",
		"bwrap-seccomp",
		"bwrap-cow",
		"bwrap-seccomp-cow",
		"bwrap-seccomp-cow-pool",
		"gvisor-systrap",
		"gvisor-snapshot",
		"gvisor-warm-pool",
		"firecracker-cold",
		"firecracker-snapshot",
	}
}

func (r *Registry) All() []Driver {
	names := r.Names()
	out := make([]Driver, 0, len(names))
	for _, n := range names {
		if d, ok := r.drivers[n]; ok {
			out = append(out, d)
		}
	}
	return out
}
