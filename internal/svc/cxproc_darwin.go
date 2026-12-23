//go:build darwin

package svc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"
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
// (limit). A process that leaves the group is not counted: a finding for the
// security review (S7).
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
	t := &cxProcess{
		cxTree: cxTree{cmd: cmd, output: output, done: make(chan cxmgr.Exit, 1),
			waited: make(chan struct{}), problem: note},
		memory: run.Memory,
	}
	if err := syscall.Setpriority(syscall.PRIO_PGRP, cmd.Process.Pid, cxNice); err != nil &&
		!errors.Is(err, syscall.ESRCH) {
		t.note("the process runs at normal priority (%v)", err)
	}
	go t.limit(memoryEvery)
	go t.wait()
	return t, nil
}

// cxNice is the nice value given to the process group of a CX instance, so
// CX CPU load yields to the tunnel while still using idle processors.
const cxNice = 10

// cxProcess is the tree of a CX process on macOS: the process group
// (cxTree), with the memory of the process watched, and the sockets of
// the group found for the decisions (cxport_darwin.go).
type cxProcess struct {
	cxTree
	// memory is the most the processes of the tree may use, in bytes.
	memory uint64

	mu sync.Mutex
	// over is why the tree was ended: it used more memory than it may.
	over error
	// notes is what is not as it should be with the process, as Problem
	// says it.
	notes string
}

// memoryEvery is how often the memory of a CX process is read. A process
// can use more than it may for that long. A test makes it short.
var memoryEvery = time.Second

// limit watches the memory of the tree, and ends it when it uses more than
// it may, looking at it once in every. It ends when the process ended (rule C3).
func (t *cxProcess) limit(every time.Duration) {
	if t.memory == 0 {
		return // no limit is asked
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-t.waited:
			return
		case <-ticker.C:
			used, err := residentOfGroup(t.PID())
			if errors.Is(err, syscall.ESRCH) {
				return
			}
			if err != nil {
				t.note("its memory cannot be read, so more than it may is not seen: %v", err)
				return
			}
			if used > t.memory {
				t.mu.Lock()
				t.over = fmt.Errorf("it used %d bytes of memory, and may use %d: "+
					"it was ended", used, t.memory)
				t.mu.Unlock()
				_ = t.Kill()
				return
			}
		}
	}
}

// note says what is not as it should be with the process, once.
func (t *cxProcess) note(format string, args ...any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.notes = joinNotes(t.notes, fmt.Sprintf(format, args...))
}

// joinNotes puts two notes in one line.
func joinNotes(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "; " + b
}

// Problem is what is not as it should be with the process.
func (t *cxProcess) Problem() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return joinNotes(t.problem, t.notes)
}

// Wait ends when the process ended, and says how. When the tree was
// ended for its memory, that is said with it.
func (t *cxProcess) Wait() cxmgr.Exit {
	exit := t.cxTree.Wait()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.over != nil {
		exit.Err = errors.Join(exit.Err, t.over)
	}
	return exit
}

// residentOfGroup is the memory of all processes of the group pgid. ESRCH
// says that there is none any more.
func residentOfGroup(pgid int) (uint64, error) {
	pids, err := groupPIDs(pgid)
	if err != nil {
		return 0, err
	}
	var sum uint64
	found := false
	for _, pid := range pids {
		used, err := residentOf(int(pid))
		if errors.Is(err, syscall.ESRCH) {
			continue // it ended meanwhile
		}
		if err != nil {
			return 0, err
		}
		found = true
		sum += used
	}
	if !found {
		return 0, syscall.ESRCH
	}
	return sum, nil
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
