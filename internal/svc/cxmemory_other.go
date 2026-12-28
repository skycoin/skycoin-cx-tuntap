//go:build !windows

package svc

import (
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

// The memory and the priority of a CX process on macOS and on Linux. What
// asks the kernel for the memory of a process (residentOf), and for the
// processes of a group (groupPIDs), is of each system.

// lookAfter makes the tree of the process that cmd started: at a lower
// priority, and with its memory watched. note is what is not as it should
// be with it already.
func lookAfter(cmd *exec.Cmd, output *cxOutput, memory uint64, note string) *cxProcess {
	t := &cxProcess{
		cxTree: cxTree{cmd: cmd, output: output, done: make(chan cxmgr.Exit, 1),
			waited: make(chan struct{}), problem: note},
		memory: memory,
	}
	if err := syscall.Setpriority(syscall.PRIO_PGRP, cmd.Process.Pid, cxNice); err != nil &&
		!errors.Is(err, syscall.ESRCH) {
		t.note("the process runs at normal priority (%v)", err)
	}
	go t.limit(memoryEvery)
	go t.wait()
	return t
}

// cxNice is the nice value given to the process group of a CX instance, so
// CX CPU load yields to the tunnel while still using idle processors.
const cxNice = 10

// cxProcess is the tree of a CX process on macOS and Linux: the process
// group (cxTree), with the memory of the process watched. The sockets of the
// group are found for the decisions (cxport_unix.go).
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
	var pids []uint32
	said := false
	for look := 0; ; look++ {
		select {
		case <-t.waited:
			return
		case <-ticker.C:
			// What left the group is not counted: it is ended.
			if look%listGroupEvery == 0 {
				if err := endCXStrays(); err != nil && !said {
					said = true
					t.note("%v", err)
				}
			}
			var used uint64
			err := error(syscall.ESRCH)
			if look%listGroupEvery != 0 {
				used, err = residentOfAll(pids)
			}
			// All that were known may be gone, and others be there.
			if errors.Is(err, syscall.ESRCH) {
				if pids, err = groupPIDs(t.PID()); err == nil {
					used, err = residentOfAll(pids)
				}
			}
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

// residentOfAll is the memory of the processes pids together. ESRCH says that
// none of them is there any more.
func residentOfAll(pids []uint32) (uint64, error) {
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
