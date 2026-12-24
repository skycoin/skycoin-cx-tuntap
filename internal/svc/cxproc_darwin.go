//go:build darwin

package svc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

// Start is cxmgr.System.Start on macOS.
//
// The process does not run as root, the account of the service: it runs
// as the account of the CX processes (cxaccount_darwin.go), and the
// folder of the instance is given to that account before, as the program
// in it is. When the account cannot be had, no process is started
// (S4-01).
//
// The process is in a process group of its own, with everything it
// starts. macOS has no job object: what the process started is ended
// with it, by a signal to the group (cxTree), when the manager ends it.
// What a server that dies leaves running is ended by its guard, or by the
// next server before it starts an instance (guard_darwin.go).
//
// The memory of the process is not limited by the system: macOS enforces
// no limit on what a process may allocate (neither the limit of its data
// nor that of its address space stops a program). So the tree watches
// its processes, and ends them when they use more than they may together
// (limit). A process that leaves the group is not counted (S7-14).
func (CXProcesses) Start(run cxmgr.Run) (cxmgr.Tree, error) {
	cred, note, err := cxCredential()
	if err != nil {
		return nil, err
	}
	if cred != nil {
		// The process comes to its own folder by its full path, and the
		// manager made the folders for root alone: the folder of all the
		// instances lets the account pass through it, and nothing more
		// (S4-01). Without that, the first start of an instance after an
		// install was refused with "permission denied" (the root test of
		// 21 December 2026).
		above := filepath.Dir(filepath.Clean(run.Dir))
		if err := passCXFolder(above); err != nil {
			return nil, fmt.Errorf("the folder of all the instances, %s: %w", above, err)
		}
		if err := giveCXFolder(run.Dir, int(cred.Uid), int(cred.Gid)); err != nil {
			return nil, fmt.Errorf("giving the folder of the instance to its "+
				"process: %w", err)
		}
	}
	output, err := newCXOutput(run)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(run.Program, run.Args...)
	cmd.Dir, cmd.Env = run.Dir, cxEnvironment(run.Dir)
	stdout, stderr := output.files()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = run.Stdin, stdout, stderr
	// A process group of its own, with the process as its leader: a
	// signal reaches the process and all it started, and nothing else.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: cred}
	if err := cmd.Start(); err != nil {
		return nil, errors.Join(err, output.abandon())
	}
	output.given()
	return lookAfter(cmd, output, run.Memory, note), nil
}

// residentOf is the memory the process pid has in the machine, in bytes.
// The kernel is asked through proc_info, which needs no library.
func residentOf(pid int) (uint64, error) {
	// struct proc_taskinfo begins with the sizes of the virtual and the
	// resident memory, as numbers of 8 bytes. The kernel answers only to a
	// buffer that holds the whole of it.
	var info [taskInfoSize]byte
	n, _, errno := syscall.Syscall6(syscall.SYS_PROC_INFO,
		procInfoCallPIDInfo, uintptr(pid), procPIDTaskInfo, 0,
		uintptr(unsafe.Pointer(&info)), uintptr(len(info)))
	if errno != 0 {
		return 0, errno
	}
	if n < uintptr(len(info)) {
		return 0, fmt.Errorf("the kernel says of the memory of %d %d bytes, and %d are read", pid, n, len(info))
	}
	return binary.NativeEndian.Uint64(info[8:]), nil
}
