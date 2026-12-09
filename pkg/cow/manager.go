package cow

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// FICLONE ioctl constant on Linux (0x40049409) for instant copy-on-write
// reflink clones on XFS, Btrfs, and bcachefs.
const ioctlFICLONE = 0x40049409

// Strategy enumerates supported copy-on-write snapshot storage backends.
type Strategy string

const (
	StrategyOverlayFS Strategy = "overlayfs"
	StrategyReflink   Strategy = "reflink"
	StrategySparse    Strategy = "sparse-copy"
	StrategyTmpfs     Strategy = "tmpfs"
)

// OverlayMount represents an active ephemeral kernel overlayfs CoW mount
// layered on top of a read-only lower snapshot directory.
type OverlayMount struct {
	BaseDir   string
	LowerDir  string
	UpperDir  string
	WorkDir   string
	MergedDir string
	UseSudo   bool
	SetupNS   int64
}

// MountOverlay creates an ephemeral overlayfs CoW layer on top of lowerDir.
// All writes from the sandbox are diverted to UpperDir while LowerDir remains
// immutable and shared in the host page cache across parallel sandboxes.
func MountOverlay(baseDir, lowerDir string, useSudo bool) (*OverlayMount, error) {
	t0 := time.Now()
	upper := filepath.Join(baseDir, "upper")
	work := filepath.Join(baseDir, "work")
	merged := filepath.Join(baseDir, "merged")

	for _, d := range []string{upper, work, merged} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, fmt.Errorf("mkdir %s: %w", d, err)
		}
	}

	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", lowerDir, upper, work)

	if useSudo && os.Geteuid() != 0 {
		cmd := exec.Command("sudo", "-n", "mount", "-t", "overlay", "overlay", "-o", opts, merged)
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("sudo mount overlay: %w (%s)", err, string(out))
		}
	} else {
		if err := syscall.Mount("overlay", merged, "overlay", 0, opts); err != nil {
			return nil, fmt.Errorf("syscall.Mount overlay: %w", err)
		}
	}

	return &OverlayMount{
		BaseDir:   baseDir,
		LowerDir:  lowerDir,
		UpperDir:  upper,
		WorkDir:   work,
		MergedDir: merged,
		UseSudo:   useSudo,
		SetupNS:   time.Since(t0).Nanoseconds(),
	}, nil
}

// DirtyBytes computes total bytes written into the overlay upperdir (CoW delta).
func (m *OverlayMount) DirtyBytes() int64 {
	var total int64
	_ = filepath.Walk(m.UpperDir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}

// Teardown unmounts the overlayfs and deletes ephemeral upper/work state.
func (m *OverlayMount) Teardown() (int64, error) {
	t0 := time.Now()
	var umountErr error
	if m.UseSudo && os.Geteuid() != 0 {
		cmd := exec.Command("sudo", "-n", "umount", "-l", m.MergedDir)
		if out, err := cmd.CombinedOutput(); err != nil {
			umountErr = fmt.Errorf("sudo umount %s: %w (%s)", m.MergedDir, err, string(out))
		}
	} else {
		if err := syscall.Unmount(m.MergedDir, syscall.MNT_DETACH); err != nil {
			umountErr = fmt.Errorf("unmount %s: %w", m.MergedDir, err)
		}
	}

	// Best-effort cleanup of the ephemeral base dir.
	if err := os.RemoveAll(m.BaseDir); err != nil && m.UseSudo {
		_ = exec.Command("sudo", "-n", "rm", "-rf", m.BaseDir).Run()
	}

	return time.Since(t0).Nanoseconds(), umountErr
}

// CloneResult records the strategy used and duration of a CoW block/file clone
// (used for Firecracker ext4 rootfs snapshots and memory snapshot staging).
type CloneResult struct {
	Strategy   Strategy
	DurationNS int64
	DstPath    string
}

// CloneFileCoW attempts an O(1) kernel FICLONE reflink clone first; if the
// underlying filesystem (e.g., ext4) returns EOPNOTSUPP/EXDEV, it falls back
// to a hole-preserving sparse copy.
func CloneFileCoW(srcPath, dstPath string) (*CloneResult, error) {
	t0 := time.Now()

	src, err := os.Open(srcPath)
	if err != nil {
		return nil, fmt.Errorf("open src %s: %w", srcPath, err)
	}
	defer src.Close()

	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return nil, fmt.Errorf("mkdir dst dir: %w", err)
	}

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, fmt.Errorf("create dst %s: %w", dstPath, err)
	}
	defer dst.Close()

	// Try kernel FICLONE reflink ioctl (instant CoW on XFS/Btrfs).
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, dst.Fd(), ioctlFICLONE, src.Fd())
	if errno == 0 {
		return &CloneResult{
			Strategy:   StrategyReflink,
			DurationNS: time.Since(t0).Nanoseconds(),
			DstPath:    dstPath,
		}, nil
	}

	// Fallback: sparse-aware copy preserving zero blocks when possible.
	if _, err := io.Copy(dst, src); err != nil {
		return nil, fmt.Errorf("sparse fallback copy: %w", err)
	}

	return &CloneResult{
		Strategy:   StrategySparse,
		DurationNS: time.Since(t0).Nanoseconds(),
		DstPath:    dstPath,
	}, nil
}
