package sandbox

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// Linux userfaultfd ioctl constants (x86_64 / arm64).
const (
	uffdioCopyIoctl  = 0xc028aa03
	uffdEventPageflt = 0x12
)

// UFFDMemoryRegion matches Firecracker's JSON memory mapping descriptor sent
// alongside the UFFD file descriptor over the Unix socket via SCM_RIGHTS.
type UFFDMemoryRegion struct {
	BaseHostVirtAddr uint64 `json:"base_host_virt_addr"`
	Size             uint64 `json:"size"`
	Offset           uint64 `json:"offset"`
	PageSizeBytes    uint64 `json:"page_size"`
}

// uffdioCopy matches struct uffdio_copy from <linux/userfaultfd.h>.
type uffdioCopy struct {
	Dst  uint64
	Src  uint64
	Len  uint64
	Mode uint64
	Copy int64
}

// UFFDStats records lazy demand-paging telemetry for snapshot restore analysis.
type UFFDStats struct {
	PageFaults     uint64 `json:"page_faults"`
	BytesServed    uint64 `json:"bytes_served"`
	TotalFaultNS   int64  `json:"total_fault_ns"`
	WorkingSetMiB  float64 `json:"working_set_mib"`
}

// UFFDPager implements Firecracker's userfaultfd lazy demand-paging server.
// Instead of eagerly reading the entire 128+ MiB guest memory snapshot before
// resuming execution, it mmaps the read-only snapshot file once and serves only
// the guest pages touched during workload execution via UFFDIO_COPY.
type UFFDPager struct {
	sockPath string
	memData  []byte
	memFile  *os.File
	listener *net.UnixListener

	faults      atomic.Uint64
	bytesServed atomic.Uint64
	totalNS     atomic.Int64

	traceMu        sync.Mutex
	recordTrace    bool
	faultOffsets   []uint64
	prefetchedPgs  atomic.Uint64

	stopOnce sync.Once
	closed   chan struct{}
}

// StartUFFDPager mmaps memFilePath read-only (shared page cache across all
// concurrent microVM restores) and listens on sockPath for Firecracker's UFFD
// file descriptor handoff.
func StartUFFDPager(sockPath, memFilePath string) (*UFFDPager, error) {
	_ = os.Remove(sockPath)

	f, err := os.Open(memFilePath)
	if err != nil {
		return nil, fmt.Errorf("open snapshot mem %s: %w", memFilePath, err)
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}

	var memData []byte
	if st.Size() > 0 {
		memData, err = syscall.Mmap(int(f.Fd()), 0, int(st.Size()), syscall.PROT_READ, syscall.MAP_SHARED)
		if err != nil {
			f.Close()
			return nil, fmt.Errorf("mmap snapshot mem: %w", err)
		}
	}

	addr, err := net.ResolveUnixAddr("unix", sockPath)
	if err != nil {
		_ = syscall.Munmap(memData)
		f.Close()
		return nil, err
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		_ = syscall.Munmap(memData)
		f.Close()
		return nil, err
	}

	p := &UFFDPager{
		sockPath: sockPath,
		memData:  memData,
		memFile:  f,
		listener: ln,
		closed:   make(chan struct{}),
	}

	go p.acceptLoop()
	return p, nil
}

func (p *UFFDPager) acceptLoop() {
	for {
		conn, err := p.listener.AcceptUnix()
		if err != nil {
			select {
			case <-p.closed:
				return
			default:
				return
			}
		}
		go p.handleFirecrackerConn(conn)
	}
}

func (p *UFFDPager) handleFirecrackerConn(conn *net.UnixConn) {
	defer conn.Close()

	// Firecracker sends JSON-encoded []UFFDMemoryRegion + the UFFD fd via SCM_RIGHTS.
	buf := make([]byte, 8192)
	oob := make([]byte, syscall.CmsgSpace(4))
	n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil || n == 0 {
		return
	}

	var regions []UFFDMemoryRegion
	if err := json.Unmarshal(buf[:n], &regions); err != nil {
		return
	}

	scms, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(scms) == 0 {
		return
	}
	fds, err := syscall.ParseUnixRights(&scms[0])
	if err != nil || len(fds) == 0 {
		return
	}

	uffd := fds[0]
	defer syscall.Close(uffd)

	p.serveFaults(uffd, regions)
}

// serveFaults reads 32-byte struct uffd_msg events from uffd and resolves each
// page fault directly from the shared mmap'd snapshot memory file.
func (p *UFFDPager) serveFaults(uffd int, regions []UFFDMemoryRegion) {
	msgBuf := make([]byte, 32)
	pageSize := uint64(os.Getpagesize())

	for {
		select {
		case <-p.closed:
			return
		default:
		}

		n, err := syscall.Read(uffd, msgBuf)
		if err != nil || n < 32 {
			return
		}
		event := msgBuf[0]
		if event != uffdEventPageflt {
			continue
		}

		t0 := time.Now()
		// struct uffd_msg: event(u8) + pad(7) + pagefault.flags(u64) + pagefault.address(u64)
		faultAddr := binary.LittleEndian.Uint64(msgBuf[16:24])
		alignedAddr := faultAddr & ^(pageSize - 1)

		fileOffset, ok := translateGuestFault(alignedAddr, regions)
		if !ok || fileOffset+pageSize > uint64(len(p.memData)) {
			continue
		}

		copyReq := uffdioCopy{
			Dst: alignedAddr,
			Src: uint64(uintptr(unsafe.Pointer(&p.memData[fileOffset]))),
			Len: pageSize,
		}
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(uffd), uffdioCopyIoctl, uintptr(unsafe.Pointer(&copyReq)))
		if errno == 0 {
			p.faults.Add(1)
			p.bytesServed.Add(pageSize)
			p.totalNS.Add(time.Since(t0).Nanoseconds())
			if p.recordTrace {
				p.traceMu.Lock()
				p.faultOffsets = append(p.faultOffsets, fileOffset)
				p.traceMu.Unlock()
			}
		}
	}
}

// EnableFaultRecording captures exact faulting snapshot file offsets so a
// subsequent restore can prefetch only the hot working set (record-and-prefetch).
func (p *UFFDPager) EnableFaultRecording(enable bool) {
	p.traceMu.Lock()
	p.recordTrace = enable
	p.traceMu.Unlock()
}

// RecordedFaultOffsets returns a copy of the ordered faulting file offsets.
func (p *UFFDPager) RecordedFaultOffsets() []uint64 {
	p.traceMu.Lock()
	defer p.traceMu.Unlock()
	out := make([]uint64, len(p.faultOffsets))
	copy(out, p.faultOffsets)
	return out
}

// PrefetchHotPages issues MADV_WILLNEED over coalesced contiguous runs of
// previously-recorded faulting page offsets in the shared mmap'd snapshot file,
// eliminating cold disk I/O stalls on subsequent restores without reading the
// full 128+ MiB guest RAM image.
func (p *UFFDPager) PrefetchHotPages(offsets []uint64) (int, error) {
	if len(p.memData) == 0 || len(offsets) == 0 {
		return 0, nil
	}
	pageSize := uint64(os.Getpagesize())
	seen := make(map[uint64]struct{}, len(offsets))
	var valid []uint64
	for _, off := range offsets {
		aligned := off & ^(pageSize - 1)
		if aligned+pageSize > uint64(len(p.memData)) {
			continue
		}
		if _, dup := seen[aligned]; dup {
			continue
		}
		seen[aligned] = struct{}{}
		valid = append(valid, aligned)
	}
	if len(valid) == 0 {
		return 0, nil
	}

	// Sort and coalesce contiguous pages into minimal MADV_WILLNEED syscalls.
	for i := 1; i < len(valid); i++ {
		for j := i; j > 0 && valid[j] < valid[j-1]; j-- {
			valid[j], valid[j-1] = valid[j-1], valid[j]
		}
	}

	prefetched := 0
	runStart := valid[0]
	runLen := pageSize
	flush := func(start, length uint64) error {
		slice := p.memData[start : start+length]
		if err := syscall.Madvise(slice, syscall.MADV_WILLNEED); err != nil {
			return err
		}
		prefetched += int(length / pageSize)
		return nil
	}

	for _, off := range valid[1:] {
		if off == runStart+runLen {
			runLen += pageSize
		} else {
			if err := flush(runStart, runLen); err != nil {
				return prefetched, err
			}
			runStart = off
			runLen = pageSize
		}
	}
	if err := flush(runStart, runLen); err != nil {
		return prefetched, err
	}
	p.prefetchedPgs.Add(uint64(prefetched))
	return prefetched, nil
}

// translateGuestFault maps a faulting host virtual address into its byte offset
// inside Firecracker's memory snapshot file.
func translateGuestFault(alignedAddr uint64, regions []UFFDMemoryRegion) (uint64, bool) {
	for _, r := range regions {
		if alignedAddr >= r.BaseHostVirtAddr && alignedAddr < r.BaseHostVirtAddr+r.Size {
			return r.Offset + (alignedAddr - r.BaseHostVirtAddr), true
		}
	}
	return 0, false
}

// Stats returns demand-paging statistics showing how small the actual hot
// working set is compared to total guest RAM.
func (p *UFFDPager) Stats() UFFDStats {
	b := p.bytesServed.Load()
	return UFFDStats{
		PageFaults:    p.faults.Load(),
		BytesServed:   b,
		TotalFaultNS:  p.totalNS.Load(),
		WorkingSetMiB: float64(b) / (1024.0 * 1024.0),
	}
}

func (p *UFFDPager) Close() error {
	p.stopOnce.Do(func() {
		close(p.closed)
		if p.listener != nil {
			_ = p.listener.Close()
		}
		if len(p.memData) > 0 {
			_ = syscall.Munmap(p.memData)
		}
		if p.memFile != nil {
			_ = p.memFile.Close()
		}
		_ = os.Remove(p.sockPath)
	})
	return nil
}
