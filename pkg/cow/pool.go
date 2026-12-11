package cow

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// OverlayPool pre-mounts kernel overlayfs CoW layers in background goroutines
// and retires used mounts asynchronously, removing mount(2)/umount2(2)
// namespace_sem contention from the sandbox critical path.
type OverlayPool struct {
	baseDir  string
	lowerDir string
	useSudo  bool
	size     int

	ready    chan *OverlayMount
	retire   chan *OverlayMount
	seq      atomic.Uint64
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// NewOverlayPool starts background mount replenishers and teardown reapers.
func NewOverlayPool(baseDir, lowerDir string, useSudo bool, poolSize, workers int) *OverlayPool {
	if poolSize < 1 {
		poolSize = 8
	}
	if workers < 1 {
		workers = 2
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &OverlayPool{
		baseDir:  baseDir,
		lowerDir: lowerDir,
		useSudo:  useSudo,
		size:     poolSize,
		ready:    make(chan *OverlayMount, poolSize),
		retire:   make(chan *OverlayMount, poolSize*4),
		cancel:   cancel,
	}

	for i := 0; i < workers; i++ {
		p.wg.Add(1)
		go p.replenishLoop(ctx)
	}
	for i := 0; i < workers; i++ {
		p.wg.Add(1)
		go p.reaperLoop()
	}

	// Pre-fill initial pool before benchmark epoch begins.
	p.WaitWarm(ctx, poolSize, 10*time.Second)
	return p
}

func (p *OverlayPool) WaitWarm(ctx context.Context, target int, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for len(p.ready) < target && time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func (p *OverlayPool) replenishLoop(ctx context.Context) {
	defer p.wg.Done()
	for {
		if ctx.Err() != nil {
			return
		}
		id := p.seq.Add(1)
		dir := filepath.Join(p.baseDir, fmt.Sprintf("pool-ovl-%06d", id))
		m, err := MountOverlay(dir, p.lowerDir, p.useSudo)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Millisecond):
				continue
			}
		}
		select {
		case p.ready <- m:
		case <-ctx.Done():
			_, _ = m.Teardown()
			return
		}
	}
}

func (p *OverlayPool) reaperLoop() {
	defer p.wg.Done()
	for m := range p.retire {
		_, _ = m.Teardown()
	}
}

// Acquire returns a pre-mounted CoW overlay layer immediately if warmed, or
// mounts one inline as fallback if the pool is temporarily drained.
func (p *OverlayPool) Acquire(ctx context.Context) (*OverlayMount, int64, error) {
	t0 := time.Now()
	select {
	case m := <-p.ready:
		return m, time.Since(t0).Nanoseconds(), nil
	default:
		// Pool momentarily drained under burst; wait briefly before fallback mount.
		select {
		case m := <-p.ready:
			return m, time.Since(t0).Nanoseconds(), nil
		case <-ctx.Done():
			return nil, time.Since(t0).Nanoseconds(), ctx.Err()
		case <-time.After(15 * time.Millisecond):
			id := p.seq.Add(1)
			dir := filepath.Join(p.baseDir, fmt.Sprintf("fallback-ovl-%06d", id))
			m, err := MountOverlay(dir, p.lowerDir, p.useSudo)
			return m, time.Since(t0).Nanoseconds(), err
		}
	}
}

// Release retires a used overlay mount asynchronously so teardown stays off the
// request critical path.
func (p *OverlayPool) Release(m *OverlayMount) int64 {
	t0 := time.Now()
	select {
	case p.retire <- m:
	default:
		_, _ = m.Teardown()
	}
	return time.Since(t0).Nanoseconds()
}

// Close stops replenishers and tears down all pooled and retired mounts cleanly.
func (p *OverlayPool) Close() {
	p.cancel()
	// Drain any mounts still sitting in ready.
	drainDone := false
	for !drainDone {
		select {
		case m := <-p.ready:
			_, _ = m.Teardown()
		default:
			drainDone = true
		}
	}
	close(p.retire)
	p.wg.Wait()
	// Drain any final mount produced just before cancel took effect.
	for {
		select {
		case m := <-p.ready:
			_, _ = m.Teardown()
		default:
			return
		}
	}
}
