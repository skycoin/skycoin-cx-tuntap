//go:build !windows

package svc

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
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
// that ended and waits for the one that started it to take note of it is
// gone: it can do nothing more. On Linux that one is found in /proc; on
// macOS launchd takes note of every process whose starter ended, at once.
func processGone(pid int) bool {
	err := syscall.Kill(pid, 0)
	if errors.Is(err, syscall.ESRCH) {
		return true
	}
	if runtime.GOOS == "linux" {
		status, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err == nil && strings.Contains(string(status), ") Z ") {
			return true
		}
	}
	return false
}

// standInAccount is account.cx. On macOS and Linux a CX process has the
// account of the server until M7 and M9 give it one of its own.
func standInAccount([]string) int {
	fmt.Println("no account of its own on this system yet")
	return 0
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
