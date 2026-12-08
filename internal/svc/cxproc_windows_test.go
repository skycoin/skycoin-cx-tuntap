package svc

import (
	"errors"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/skycoin/tuntap/internal/cxmgr"
)

// What a process is on Windows, for the tests of the processes.

var procIsProcessInJob = windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob")

// currentProcessInJob reports whether the current process is already in a
// Windows job object.
func currentProcessInJob() bool {
	var inJob int32
	r1, _, _ := procIsProcessInJob.Call(uintptr(windows.CurrentProcess()), 0,
		uintptr(unsafe.Pointer(&inJob)))
	return r1 != 0 && inJob != 0
}

// killFromOutside ends the process as another program could.
func killFromOutside(t testing.TB, pid int) {
	t.Helper()
	process, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		t.Fatalf("opening process %d from outside: %v", pid, err)
	}
	defer windows.CloseHandle(process)
	if err := windows.TerminateProcess(process, 1); err != nil {
		t.Fatalf("ending process %d from outside: %v", pid, err)
	}
}

// processAlive says whether there is a process with the pid that did not
// end.
func processAlive(pid int) bool {
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(process)
	return !ended(process)
}

// processGone says whether no process with the pid is there any more, or
// it ended.
func processGone(pid int) bool {
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return true // there is no such process
	}
	defer windows.CloseHandle(process)
	return ended(process)
}

// ended says whether the process ended, from its handle.
func ended(process windows.Handle) bool {
	state, err := windows.WaitForSingleObject(process, 0)
	return err == nil && state == windows.WAIT_OBJECT_0
}

// TestProcessIsInItsJobAtItsFirstInstructionAndStartsAGrandchild verifies
// R4-01 / S4-02: the server job is established before launch, the child is
// already inside its per-instance job at its first instruction, and both
// child and grandchild die when the instance stops.
func TestProcessIsInItsJobAtItsFirstInstructionAndStartsAGrandchild(t *testing.T) {
	ct := newStandIn(t)
	st := ct.start(instance("jobcheck", "jobcheck.cx"))
	pid := st.PID
	if st.Warning != "" {
		t.Fatalf("the instance reported a warning: %q", st.Warning)
	}
	if line := ct.logHas("jobcheck", "injob "); line != "injob true" {
		t.Errorf("the child reported %q, want %q", line, "injob true")
	}
	child := thePIDOf(t, ct.logHas("jobcheck", "child "))
	if child == pid || !processAlive(child) {
		t.Fatalf("the grandchild %d is not alive (parent %d)", child, pid)
	}
	ct.stop("jobcheck")
	noProcessLeft(t, pid, child)
}

// TestFailedJobAssignmentLeavesNoProcess verifies R4-01 / S4-02: when
// assigning the suspended child to its per-instance job fails, Start
// returns an error, terminates the suspended child so no process runs
// outside a job, and leaves no output from it.
func TestFailedJobAssignmentLeavesNoProcess(t *testing.T) {
	ct := newStandIn(t)
	// Ensure server job is already set up so only the per-instance
	// assignment fails below.
	if err := ensureServerJob(); err != nil {
		t.Fatalf("ensureServerJob: %v", err)
	}

	injected := errors.New("injected job assignment failure")
	var capturedPID int
	orig := assignProcessToJob
	assignProcessToJob = func(job windows.Handle, process windows.Handle) error {
		if id, err := windows.GetProcessId(process); err == nil {
			capturedPID = int(id)
		}
		return injected
	}
	t.Cleanup(func() { assignProcessToJob = orig })

	if err := ct.m.Add(instance("nojob", "hello.cx")); err != nil {
		t.Fatal(err)
	}
	_, err := ct.m.Start("nojob")
	if !errors.Is(err, injected) {
		t.Fatalf("Start gave %v, want %v", err, injected)
	}
	if capturedPID == 0 {
		t.Fatal("expected a suspended child PID to be handed to assignProcessToJob")
	}
	noProcessLeft(t, capturedPID)
	if st := ct.status("nojob"); st.State != cxmgr.StateStopped || st.PID != 0 {
		t.Errorf("instance status is %+v, want stopped with no PID", st)
	}
	if log := ct.logs("nojob"); len(log) != 0 {
		t.Errorf("the suspended child wrote to the log before failing: %q", log)
	}
}

// TestFailedServerJobIsNotCachedAndStartsNoChild verifies R4-01 / S4-02:
// if establishing the server-wide job fails, Start fails before launching
// any child and does not cache the failure.
func TestFailedServerJobIsNotCachedAndStartsNoChild(t *testing.T) {
	ct := newStandIn(t)

	serverJobMu.Lock()
	wasReady := serverJobReady
	serverJobReady = false
	serverJobMu.Unlock()
	t.Cleanup(func() {
		serverJobMu.Lock()
		serverJobReady = wasReady
		serverJobMu.Unlock()
	})

	injected := errors.New("injected server job failure")
	orig := assignProcessToJob
	assignProcessToJob = func(job windows.Handle, process windows.Handle) error {
		if process == windows.CurrentProcess() {
			return injected
		}
		return orig(job, process)
	}
	t.Cleanup(func() { assignProcessToJob = orig })

	if err := ct.m.Add(instance("srvjob", "hello.cx")); err != nil {
		t.Fatal(err)
	}
	_, err := ct.m.Start("srvjob")
	if err == nil || !strings.Contains(err.Error(), injected.Error()) {
		t.Fatalf("Start gave %v, want %v", err, injected)
	}

	// Restore assignment and verify the previous failure was not cached.
	assignProcessToJob = orig
	st := ct.start(instance("srvjob", "hello.cx"))
	if st.State != cxmgr.StateRunning || st.PID == 0 {
		t.Fatalf("Start after recovery gave %+v, want running", st)
	}
	ct.isExited("srvjob")
}
