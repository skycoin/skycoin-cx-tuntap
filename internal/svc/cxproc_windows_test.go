package svc

import (
	"testing"

	"golang.org/x/sys/windows"
)

// What a process is on Windows, for the tests of the processes.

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
