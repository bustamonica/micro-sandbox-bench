package seccomp

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestCompileStrictDenyList(t *testing.T) {
	prog, err := CompileStrictDenyList()
	if err != nil {
		t.Fatalf("CompileStrictDenyList: %v", err)
	}
	if len(prog) == 0 || len(prog)%8 != 0 {
		t.Fatalf("expected non-empty 8-byte aligned BPF program, got %d bytes", len(prog))
	}
	expectedInsns := len(HighRiskSyscallsX86_64) + 6
	if len(prog)/8 != expectedInsns {
		t.Fatalf("expected %d instructions, got %d", expectedInsns, len(prog)/8)
	}
}

func TestBwrapSeccompBlocksDmesgAndKeyctl(t *testing.T) {
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap not installed")
	}

	prog, err := CompileStrictDenyList()
	if err != nil {
		t.Fatal(err)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(prog); err != nil {
		t.Fatal(err)
	}
	w.Close()
	defer r.Close()

	pyCode := `import ctypes, ctypes.util, errno
libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
buf = ctypes.create_string_buffer(128)
ctypes.set_errno(0)
r1 = libc.klogctl(3, buf, 128)
e1 = ctypes.get_errno()
ctypes.set_errno(0)
r2 = libc.syscall(250, 0, -4, 0)
e2 = ctypes.get_errno()
print(f"klogctl={r1}:{errno.errorcode.get(e1, e1)} keyctl={r2}:{errno.errorcode.get(e2, e2)}")
`

	cmd := exec.Command("bwrap",
		"--unshare-all", "--cap-drop", "ALL", "--die-with-parent",
		"--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib",
		"--ro-bind", "/lib64", "/lib64", "--ro-bind", "/bin", "/bin",
		"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
		"--seccomp", "3",
		"--", "/usr/bin/python3", "-c", pyCode,
	)
	cmd.ExtraFiles = []*os.File{r}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		t.Fatalf("bwrap --seccomp failed: %v (stderr=%s)", err, stderr.String())
	}

	got := strings.TrimSpace(stdout.String())
	if !strings.Contains(got, "klogctl=-1:EPERM") || !strings.Contains(got, "keyctl=-1:EPERM") {
		t.Fatalf("expected seccomp-bpf to block klogctl and keyctl with EPERM, got: %q", got)
	}
}
