//go:build !windows

package svc

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// What a process is on macOS and Linux, for the tests of the processes.

// currentProcessInJob is only meaningful on Windows.
func currentProcessInJob() bool { return false }

// killFromOutside ends the process as another program could: with SIGKILL,
// which nothing can hold off.
func killFromOutside(t testing.TB, pid int) {
	t.Helper()
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatalf("ending process %d from outside: %v", pid, err)
	}
}

// processAlive says whether there is a process with the pid.
func processAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}

// processGone says whether no process has the pid any more. A process
// that ended and that its parent has not collected yet (a zombie) is gone
// too: it runs nothing, and the parent may never collect it.
func processGone(pid int) bool {
	return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) || isZombie(pid)
}

// TestAProcessThatNobodyCollectedIsGone: the tests of what a CX program leaves
// behind go by processGone, and such a program collects nothing.
func TestAProcessThatNobodyCollectedIsGone(t *testing.T) {
	cmd := exec.Command(systemTool(t, "sleep"), "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	if processGone(pid) {
		t.Error("a process that runs is said to be gone")
	}
	killFromOutside(t, pid)
	for deadline := time.Now().Add(10 * time.Second); !processGone(pid); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Error("a process that ended, and was not collected, is said to run")
			break
		}
	}
	if !processAlive(pid) {
		t.Error("the process was collected: the test shows nothing")
	}
	_ = cmd.Wait() // it was killed
	if !processGone(pid) {
		t.Error("a process that was collected is said to run")
	}
}

// standInProgram is the test binary. A CX process has the account of the
// server here, and starts the binary from where it is.
func standInProgram(t testing.TB) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

// removeStandIn has nothing to remove here.
func removeStandIn() error { return nil }

// programsFor is the folder of programs that cx reads: the folder itself.
func programsFor(_ testing.TB, programs string) string { return programs }

// closedAsOnAServer does nothing here: a CX process has the account of
// the server.
func closedAsOnAServer(testing.TB, string) {}
