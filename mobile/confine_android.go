package mobile

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Android gives an app one account for all it starts, so a CX program has
// that of tuntap, and the account alone would let it do what tuntap may: open
// connections, which Android keeps out of the adapter, ask the control API
// for anything, and change config.json. What takes this from it is a filter
// of the kernel (seccomp) on the calls of its process. tuntap starts itself
// as a small step in between (RunCX), which puts the filter on and becomes
// cx. A filter cannot be taken off again, and holds for whatever the process
// does or runs later.
//
// What it leaves: the process may read the files that the app may read, for
// a filter sees no path. It has nobody to tell of them but tuntap, which
// started it.

// RunCX puts the filter on this process, and makes it the program args[0]
// with the rest as its arguments. It returns only when that failed, and
// nothing runs then.
func RunCX(args []string) error {
	if len(args) == 0 {
		return errors.New("no program is named")
	}
	// The filter is of a thread, and the one that has it becomes the program.
	runtime.LockOSThread()
	// The program ends with tuntap (package svc, CXProcesses). That too is of
	// a thread, and of this one only when it is the first.
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGKILL), 0, 0, 0); err != nil {
		return fmt.Errorf("ending with tuntap: %w", err)
	}
	if os.Getppid() == 1 {
		return errors.New("tuntap ended meanwhile")
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("giving up more rights: %w", err)
	}
	filter := cxFilter(uint32(os.Getpid()))
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0,
		uintptr(unsafe.Pointer(&prog))); errno != 0 {
		return fmt.Errorf("putting the filter on: %w", errno)
	}
	return fmt.Errorf("starting %s: %w", args[0], unix.Exec(args[0], args, os.Environ()))
}

// What the filter looks at (struct seccomp_data): the number of the call,
// the kind of processor, and the arguments, each of 8 bytes with the lower
// half first. The kernel takes the lower half alone of every argument that
// is looked at here.
const (
	callNumber = 0
	callArch   = 4
	callArgs   = 16
)

// newCalls is the first of the calls that are younger than Android 10, the
// oldest that the app runs on. A program must do without them there.
const newCalls = unix.SYS_PIDFD_SEND_SIGNAL

// refused are the calls that no CX program needs. The groups are what they
// would open.
var refused = []uint32{
	// The network, api.sock and app.sock.
	unix.SYS_SOCKET, unix.SYS_SOCKETPAIR, unix.SYS_CONNECT, unix.SYS_BIND,
	unix.SYS_LISTEN, unix.SYS_ACCEPT, unix.SYS_ACCEPT4,
	// The files, besides opening one to write (cxFilter).
	unix.SYS_MKNODAT, unix.SYS_MKDIRAT, unix.SYS_UNLINKAT, unix.SYS_SYMLINKAT,
	unix.SYS_LINKAT, unix.SYS_RENAMEAT, unix.SYS_RENAMEAT2, unix.SYS_TRUNCATE,
	unix.SYS_FTRUNCATE, unix.SYS_FALLOCATE, unix.SYS_FCHMOD, unix.SYS_FCHMODAT,
	unix.SYS_FCHOWN, unix.SYS_FCHOWNAT, unix.SYS_UTIMENSAT,
	unix.SYS_SETXATTR, unix.SYS_LSETXATTR, unix.SYS_FSETXATTR,
	unix.SYS_REMOVEXATTR, unix.SYS_LREMOVEXATTR, unix.SYS_FREMOVEXATTR,
	unix.SYS_OPEN_BY_HANDLE_AT,
	// The other processes of the app, and the end with tuntap.
	unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV,
	unix.SYS_KCMP, unix.SYS_MIGRATE_PAGES, unix.SYS_MOVE_PAGES,
	unix.SYS_RT_SIGQUEUEINFO, unix.SYS_RT_TGSIGQUEUEINFO, unix.SYS_TKILL,
	unix.SYS_SETPGID, unix.SYS_SETSID, unix.SYS_SETPRIORITY, unix.SYS_IOPRIO_SET,
	unix.SYS_SCHED_SETPARAM, unix.SYS_SCHED_SETSCHEDULER,
	unix.SYS_SCHED_SETATTR, unix.SYS_SCHED_SETAFFINITY,
	// Ways into the kernel that nothing here uses.
	unix.SYS_UNSHARE, unix.SYS_SETNS, unix.SYS_MOUNT, unix.SYS_BPF,
	unix.SYS_PERF_EVENT_OPEN, unix.SYS_USERFAULTFD, unix.SYS_ADD_KEY,
	unix.SYS_REQUEST_KEY, unix.SYS_KEYCTL,
}

// writes are the flags of an open that changes a file, or makes one. The
// services of Android are behind such an open too (/dev/binder).
const writes = unix.O_WRONLY | unix.O_RDWR | unix.O_CREAT | unix.O_TRUNC |
	unix.O_TMPFILE&^unix.O_DIRECTORY

// cxFilter is the filter for the process pid. What it refuses fails with
// EPERM, and a call that is too new with ENOSYS, as on an older kernel.
func cxFilter(pid uint32) []unix.SockFilter {
	const (
		allow = unix.SECCOMP_RET_ALLOW
		eperm = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
		nosys = unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)
	)
	load := func(at uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: at}
	}
	// when does the next statement when the test says yes, and else the one
	// after it.
	when := func(test uint16, k uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | test | unix.BPF_K, K: k, Jt: 0, Jf: 1}
	}
	unless := func(test uint16, k uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | test | unix.BPF_K, K: k, Jt: 1, Jf: 0}
	}
	ret := func(what uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: what}
	}
	f := []unix.SockFilter{
		load(callArch),
		unless(unix.BPF_JEQ, unix.AUDIT_ARCH_AARCH64), ret(unix.SECCOMP_RET_KILL_PROCESS),
		load(callNumber),
		when(unix.BPF_JGE, newCalls), ret(nosys),
	}
	for _, call := range refused {
		f = append(f, when(unix.BPF_JEQ, call), ret(eperm))
	}
	// of looks at one argument of a call: the call is refused, or goes on, as
	// the tests say. They end with a statement that returns.
	of := func(call uint32, argument uint32, tests ...unix.SockFilter) {
		f = append(f, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: call,
			Jt: 0, Jf: uint8(1 + len(tests))}, load(callArgs+8*argument))
		f = append(f, tests...)
	}
	of(unix.SYS_OPENAT, 2, when(unix.BPF_JSET, writes), ret(eperm), ret(allow))
	// A thread, and no process.
	of(unix.SYS_CLONE, 0, unless(unix.BPF_JSET, unix.CLONE_THREAD), ret(eperm), ret(allow))
	// Signals to itself alone: Go needs them.
	of(unix.SYS_KILL, 0, unless(unix.BPF_JEQ, pid), ret(eperm), ret(allow))
	of(unix.SYS_TGKILL, 0, unless(unix.BPF_JEQ, pid), ret(eperm), ret(allow))
	// The limits of its own process, which is 0 too.
	of(unix.SYS_PRLIMIT64, 0, when(unix.BPF_JEQ, 0), ret(allow),
		unless(unix.BPF_JEQ, pid), ret(eperm), ret(allow))
	of(unix.SYS_PRCTL, 0, when(unix.BPF_JEQ, unix.PR_SET_PDEATHSIG), ret(eperm), ret(allow))
	// A file can be made to send signals to another process.
	of(unix.SYS_FCNTL, 1, when(unix.BPF_JEQ, unix.F_SETOWN), ret(eperm),
		when(unix.BPF_JEQ, unix.F_SETOWN_EX), ret(eperm),
		when(unix.BPF_JEQ, unix.F_SETSIG), ret(eperm), ret(allow))
	return append(f, ret(allow))
}
