package sandbox

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestFirecrackerRESTClientLifecycle(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "fc-mock.sock")

	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	var mu sync.Mutex
	var calls []string

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	ctx := context.Background()
	client := NewFirecrackerClient(sock)
	if err := client.WaitReady(ctx, time.Second); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}

	if err := client.ConfigureColdBoot(ctx, ColdBootConfig{
		KernelPath: "/vmlinux",
		BootArgs:   "console=ttyS0",
		RootfsPath: "/rootfs.ext4",
		VCPUCount:  1,
		MemSizeMiB: 128,
		VsockUDS:   "/tmp/vsock.sock",
	}); err != nil {
		t.Fatalf("ConfigureColdBoot: %v", err)
	}

	if err := client.InstanceStart(ctx); err != nil {
		t.Fatalf("InstanceStart: %v", err)
	}
	if err := client.PatchVMState(ctx, "Paused"); err != nil {
		t.Fatalf("PatchVMState: %v", err)
	}
	if err := client.CreateSnapshot(ctx, SnapshotCreateRequest{
		SnapshotType: "Full",
		SnapshotPath: "/tmp/vm.snap",
		MemFilePath:  "/tmp/mem.snap",
	}); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	if err := client.LoadSnapshot(ctx, SnapshotLoadRequest{
		SnapshotPath:        "/tmp/vm.snap",
		EnableDiffSnapshots: true,
		ResumeVM:            true,
		MemBackend:          &MemBackend{BackendType: "Uffd", BackendPath: "/tmp/uffd.sock"},
	}); err != nil {
		t.Fatalf("LoadSnapshot: %v", err)
	}

	mu.Lock()
	got := len(calls)
	mu.Unlock()
	if got != 8 {
		t.Fatalf("expected 8 Firecracker REST API calls, got %d: %v", got, calls)
	}
}

func TestUFFDGuestFaultTranslationAndPagerStart(t *testing.T) {
	regions := []UFFDMemoryRegion{
		{BaseHostVirtAddr: 0x7f0000000000, Size: 64 * 1024 * 1024, Offset: 0, PageSizeBytes: 4096},
		{BaseHostVirtAddr: 0x7f0010000000, Size: 64 * 1024 * 1024, Offset: 64 * 1024 * 1024, PageSizeBytes: 4096},
	}

	off, ok := translateGuestFault(0x7f0000004000, regions)
	if !ok || off != 0x4000 {
		t.Fatalf("expected offset 0x4000, got ok=%v off=0x%x", ok, off)
	}

	off2, ok2 := translateGuestFault(0x7f0010002000, regions)
	if !ok2 || off2 != 64*1024*1024+0x2000 {
		t.Fatalf("expected second region offset, got ok=%v off=0x%x", ok2, off2)
	}

	if _, ok := translateGuestFault(0x1000, regions); ok {
		t.Fatalf("expected unmapped address to return ok=false")
	}

	// Verify UFFDPager mmaps a snapshot backing file and binds its Unix socket cleanly.
	dir := t.TempDir()
	memFile := filepath.Join(dir, "mem.snap")
	if err := os.WriteFile(memFile, make([]byte, 16384), 0o644); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "uffd.sock")
	pager, err := StartUFFDPager(sock, memFile)
	if err != nil {
		t.Fatalf("StartUFFDPager: %v", err)
	}
	defer pager.Close()

	st := pager.Stats()
	if st.PageFaults != 0 || st.BytesServed != 0 {
		t.Fatalf("unexpected initial stats: %+v", st)
	}

	// Verify coalesced MADV_WILLNEED record-and-prefetch over contiguous + non-contiguous pages.
	pager.EnableFaultRecording(true)
	prefetched, err := pager.PrefetchHotPages([]uint64{8192, 0, 4096, 4096, 999999})
	if err != nil {
		t.Fatalf("PrefetchHotPages: %v", err)
	}
	if prefetched != 3 {
		t.Fatalf("expected 3 deduplicated in-bounds hot pages prefetched, got %d", prefetched)
	}
}

func TestVsockDispatchProtocol(t *testing.T) {
	dir := t.TempDir()
	uds := filepath.Join(dir, "vsock.sock")
	ln, err := net.Listen("unix", uds)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 128)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("OK 1073741824\n"))
		var req map[string]any
		_ = json.NewDecoder(conn).Decode(&req)
		_ = json.NewEncoder(conn).Encode(map[string]any{
			"stdout":    "guest-ok\n",
			"stderr":    "",
			"exit_code": 0,
		})
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, errOut, rc, err := dispatchVsockCommand(ctx, uds, 5000, []string{"/bin/echo", "hi"}, nil)
	if err != nil || rc != 0 || out != "guest-ok\n" || errOut != "" {
		t.Fatalf("unexpected vsock result: out=%q errOut=%q rc=%d err=%v", out, errOut, rc, err)
	}
}
