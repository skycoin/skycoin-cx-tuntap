package svc

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

// accountNote is what a process says of its account while the server is
// not root, as the tests are: nothing on Linux, where a CX process has the
// account of the server until M9 gives it one of its own.
func accountNote() string { return "" }

// standInAccount is account.cx. On Linux a CX process has the account of
// the server until M9 gives it one of its own.
func standInAccount([]string) int {
	fmt.Println("no account of its own on this system yet")
	return 0
}

// TestDyingServerHelper is the server that dies, in a process of its own; it
// does nothing when run normally. It starts a process as the manager starts
// a CX program, says its pid, and waits to be killed.
func TestDyingServerHelper(t *testing.T) {
	if len(os.Args) != 2 || os.Args[1] != "-test.run=^TestDyingServerHelper$" {
		return
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	in, _, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	tree, err := (CXProcesses{}).Start(cxmgr.Run{Name: "orphan", Program: sleep,
		Args: []string{"60"}, Dir: t.TempDir(), Stdin: in, Stdout: io.Discard, Stderr: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("started", tree.PID())
	tree.Wait()
}

// TestAProcessEndsWithAServerThatDies: a server that is killed can end
// nothing itself, and its CX processes do not outlive it. The process here
// does not read its input, so its end tells it nothing.
func TestAProcessEndsWithAServerThatDies(t *testing.T) {
	server := exec.Command(standInProgram(t), "-test.run=^TestDyingServerHelper$")
	out, err := server.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(out).ReadString('\n')
	number, found := strings.CutPrefix(strings.TrimSpace(line), "started ")
	pid, perr := strconv.Atoi(number)
	if killed := server.Process.Kill(); killed != nil {
		t.Error(killed)
	}
	_ = server.Wait()
	if err != nil || !found || perr != nil {
		t.Fatalf("the server said %q, %v", line, err)
	}
	for deadline := time.Now().Add(10 * time.Second); !processGone(pid); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal("the process outlived the server that started it by 10 s")
		}
	}
}
