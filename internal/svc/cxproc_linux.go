//go:build linux

package svc

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

// Start is cxmgr.System.Start on Linux and on Android. On Linux the process does
// not run as root, the account of the service: it runs as the account of the CX
// processes, and the folder of the instance is given to that account before
// (cxaccount_unix.go). When the account cannot be had, no process is started
// (S4-01). On Android an app has one account for all it starts
// (docs/design/M8-android.md, section 3).
//
// The process is in a process group of its own, and its memory is watched,
// as on macOS (cxmemory_other.go). When the server dies, the kernel ends the
// process with it. What the process itself started is not ended then: systemd
// ends that, with the service, or the next server does (guard_linux.go).
func (CXProcesses) Start(run cxmgr.Run) (cxmgr.Tree, error) {
	cred, note, err := readyCXFolder(run.Dir)
	if err != nil {
		return nil, err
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
	//
	// Pdeathsig is sent when the thread that started the process ends. Go
	// ends a thread only when a goroutine that is locked to it ends
	// (runtime.LockOSThread), and nothing in the server does that on Linux.
	// The kernel forgets the signal when a process changes its account: Go
	// asks for it after that.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL, Credential: cred}
	if err := startCX(cmd); err != nil {
		return nil, errors.Join(err, output.abandon())
	}
	output.given()
	return lookAfter(cmd, output, run.Memory, note), nil
}

// listGroupEvery is at how many looks at the memory of a CX process its group
// is listed anew (cxProcess.limit). The list costs a look at every process of
// the system: once a second, that was more than all else that tuntap did on
// an idle phone. So what the process itself starts may use more than it may
// for that many seconds.
const listGroupEvery = 10

// groupPIDs is every process in the group pgid that /proc shows. Android
// shows an app its own processes alone, and those are all that can be in
// the group.
func groupPIDs(pgid int) ([]uint32, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("asking for the processes of the system: %w", err)
	}
	var pids []uint32
	for _, entry := range entries {
		pid, err := strconv.ParseUint(entry.Name(), 10, 31)
		if err != nil {
			continue // not a process
		}
		// A process that ended meanwhile, or that is another's, is in no
		// group of ours.
		if of, err := syscall.Getpgid(int(pid)); err == nil && of == pgid {
			pids = append(pids, uint32(pid))
		}
	}
	return pids, nil
}

// residentOf is the memory the process pid has in the machine, in bytes:
// the second number of /proc/<pid>/statm, in pages. ESRCH says that there is
// no such process.
func residentOf(pid int) (uint64, error) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/statm")
	if errors.Is(err, fs.ErrNotExist) {
		return 0, syscall.ESRCH
	}
	if err != nil {
		return 0, err
	}
	fields := bytes.Fields(data)
	if len(fields) < 2 {
		return 0, fmt.Errorf("the kernel says %q of the memory of %d", data, pid)
	}
	pages, err := strconv.ParseUint(string(fields[1]), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("the memory of %d: %w", pid, err)
	}
	return pages * uint64(os.Getpagesize()), nil
}
