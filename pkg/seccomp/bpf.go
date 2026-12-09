package seccomp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"runtime"
	"syscall"
)

// Classic BPF (cBPF) opcodes and seccomp return actions from <linux/filter.h>
// and <linux/seccomp.h>.
const (
	bpfLD  = 0x00
	bpfJMP = 0x05
	bpfRET = 0x06

	bpfW   = 0x00
	bpfABS = 0x20
	bpfJEQ = 0x10
	bpfK   = 0x00

	// Offsets within struct seccomp_data
	offsetNR   = 0 // __u32 nr
	offsetArch = 4 // __u32 arch

	// Audit architecture constants
	auditArchX86_64  = 0xc000003e
	auditArchAArch64 = 0xc00000b7

	// Seccomp return actions
	retKillProcess = 0x80000000
	retErrno       = 0x00050000
	retAllow       = 0x7fff0000
)

// SockFilter matches Linux `struct sock_filter` (8 bytes per instruction).
type SockFilter struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

// HighRiskSyscallsX86_64 lists high-risk kernel-surface syscalls blocked by
// the strict micro-sandbox seccomp-bpf deny-list on x86_64.
// Notably blocks syslog (103, prevents host dmesg ring-buffer leaks), keyctl
// (250), io_uring (425-427), bpf (321), userfaultfd (323), and namespace/mount
// escape primitives.
var HighRiskSyscallsX86_64 = []uint32{
	101, // ptrace
	103, // syslog (klogctl / host dmesg leak)
	155, // pivot_root
	161, // chroot
	165, // mount
	166, // umount2
	169, // reboot
	170, // sethostname
	175, // init_module
	176, // delete_module
	246, // kexec_load
	248, // add_key
	249, // request_key
	250, // keyctl
	272, // unshare
	298, // perf_event_open
	304, // open_by_handle_at
	308, // setns
	310, // process_vm_readv
	311, // process_vm_writev
	313, // finit_module
	320, // kexec_file_load
	321, // bpf
	323, // userfaultfd
	425, // io_uring_setup
	426, // io_uring_enter
	427, // io_uring_register
}

// HighRiskSyscallsARM64 is the corresponding aarch64 syscall deny-list.
var HighRiskSyscallsARM64 = []uint32{
	117, // ptrace
	116, // syslog
	41,  // pivot_root
	51,  // chroot
	40,  // mount
	39,  // umount2
	142, // reboot
	161, // sethostname
	105, // init_module
	106, // delete_module
	104, // kexec_load
	217, // add_key
	218, // request_key
	219, // keyctl
	97,  // unshare
	241, // perf_event_open
	265, // open_by_handle_at
	268, // setns
	270, // process_vm_readv
	271, // process_vm_writev
	273, // finit_module
	294, // kexec_file_load
	280, // bpf
	282, // userfaultfd
	425, // io_uring_setup
	426, // io_uring_enter
	427, // io_uring_register
}

// CompileStrictDenyList compiles a native-endian binary cBPF program ready to
// stream directly to `bwrap --seccomp <fd>`.
func CompileStrictDenyList() ([]byte, error) {
	var arch uint32
	var deny []uint32

	switch runtime.GOARCH {
	case "amd64":
		arch = auditArchX86_64
		deny = HighRiskSyscallsX86_64
	case "arm64":
		arch = auditArchAArch64
		deny = HighRiskSyscallsARM64
	default:
		return nil, fmt.Errorf("unsupported seccomp architecture %q", runtime.GOARCH)
	}

	return CompileProgram(arch, deny, uint32(syscall.EPERM))
}

// CompileProgram assembles a cBPF seccomp filter that:
//  1. Verifies seccomp_data.arch == arch (prevents 32-bit/x32 syscall confusion
//     by terminating the process on arch mismatch).
//  2. Loads seccomp_data.nr and returns SECCOMP_RET_ERRNO|errnoCode for every
//     denied syscall number.
//  3. Returns SECCOMP_RET_ALLOW for all remaining syscalls.
func CompileProgram(arch uint32, deniedSyscalls []uint32, errnoCode uint32) ([]byte, error) {
	if len(deniedSyscalls) > 250 {
		return nil, fmt.Errorf("deny-list too large for 8-bit cBPF jump offsets (%d > 250)", len(deniedSyscalls))
	}

	insns := make([]SockFilter, 0, len(deniedSyscalls)+6)

	// 0: Load arch
	insns = append(insns, SockFilter{Code: bpfLD | bpfW | bpfABS, K: offsetArch})
	// 1: If arch == expected, jump over KILL (jt=1, jf=0)
	insns = append(insns, SockFilter{Code: bpfJMP | bpfJEQ | bpfK, Jt: 1, Jf: 0, K: arch})
	// 2: Arch mismatch -> KILL_PROCESS
	insns = append(insns, SockFilter{Code: bpfRET | bpfK, K: retKillProcess})
	// 3: Load syscall nr
	insns = append(insns, SockFilter{Code: bpfLD | bpfW | bpfABS, K: offsetNR})

	// 4 .. 4+N-1: Check each denied syscall. If matched, jump to the final
	// RET ERRNO instruction located after all remaining checks + RET ALLOW.
	n := len(deniedSyscalls)
	for i, nr := range deniedSyscalls {
		remainingChecks := n - 1 - i
		// Skip remainingChecks + 1 (the RET ALLOW instruction) to land on RET ERRNO
		jt := uint8(remainingChecks + 1)
		insns = append(insns, SockFilter{
			Code: bpfJMP | bpfJEQ | bpfK,
			Jt:   jt,
			Jf:   0,
			K:    nr,
		})
	}

	// Default: ALLOW
	insns = append(insns, SockFilter{Code: bpfRET | bpfK, K: retAllow})
	// Deny target: ERRNO(errnoCode)
	insns = append(insns, SockFilter{Code: bpfRET | bpfK, K: retErrno | (errnoCode & 0xffff)})

	var buf bytes.Buffer
	buf.Grow(len(insns) * 8)
	for _, f := range insns {
		if err := binary.Write(&buf, binary.LittleEndian, f); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}
