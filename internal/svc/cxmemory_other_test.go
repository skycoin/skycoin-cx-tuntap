//go:build !windows

package svc

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

// The memory of a process on macOS and Linux, read from the kernel and
// watched.

// TestTheMemoryOfAProcessIsRead: the kernel says what a process has in
// the machine, and says of one that is not there that it is not.
func TestTheMemoryOfAProcessIsRead(t *testing.T) {
	used, err := residentOf(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if used < 1<<20 || used > 8<<30 {
		t.Errorf("this process is said to use %d bytes; want some megabytes", used)
	}
	// A process that is not there. The number is above what the systems
	// give.
	if _, err := residentOf(2000000000); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("the memory of a process that is not there: %v; want ESRCH", err)
	}
}

// systemTool is a program of the system by its full path. The tests run with
// the folder of Go alone in the PATH too (docs/BUILD.md, "Proof of the offline
// build"). Android has its programs in /system/bin.
func systemTool(t *testing.T, name string) string {
	t.Helper()
	for _, folder := range []string{"/bin/", "/system/bin/"} {
		if _, err := os.Stat(folder + name); err == nil {
			return folder + name
		}
	}
	t.Fatalf("the system has no %s", name)
	return ""
}

// TestTheMemoryOfAGroupIsAddedUp: what a process starts counts too.
func TestTheMemoryOfAGroupIsAddedUp(t *testing.T) {
	child := exec.Command(systemTool(t, "sh"), "-c", systemTool(t, "sleep")+" 60 & wait")
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	pgid := child.Process.Pid
	t.Cleanup(func() { _ = syscall.Kill(-pgid, syscall.SIGKILL); _ = child.Wait() })
	var pids []uint32
	for deadline := time.Now().Add(10 * time.Second); len(pids) < 2; time.Sleep(10 * time.Millisecond) {
		var err error
		if pids, err = groupPIDs(pgid); err != nil || time.Now().After(deadline) {
			t.Fatalf("the group has the processes %v, %v; want two", pids, err)
		}
	}
	alone, err := residentOf(pgid)
	if err != nil {
		t.Fatal(err)
	}
	if both, err := residentOfAll(pids); err != nil || both <= alone {
		t.Errorf("the group uses %d bytes, %v, and its first process %d; want more", both, err, alone)
	}
	if _, err := residentOfAll([]uint32{2000000000}); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("the memory of processes that are not there: %v; want ESRCH", err)
	}
}

// hogBytes is what the helper takes in its memory: more than the limit it
// is given.
const hogBytes = 200 << 20

// TestMemoryHelperChild is invoked as a child process by the tests of the
// memory; it does nothing when run normally.
func TestMemoryHelperChild(t *testing.T) {
	if len(os.Args) != 2 || os.Args[1] != "-test.run=^TestMemoryHelperChild$" {
		return
	}
	os.Exit(runMemoryHelper())
}

// runMemoryHelper takes hogBytes in its memory, says so, and waits for its
// input to end.
func runMemoryHelper() int {
	block := make([]byte, hogBytes)
	for i := 0; i < len(block); i += 4096 {
		block[i] = 1 // a page is in the machine when it is written
	}
	fmt.Println("HOG")
	_, _ = io.ReadAll(os.Stdin)
	return 0
}

// memoryChild is the helper, started as the manager starts a CX program,
// with the limit memory. How it ended is noted once, by one who waits for
// it: a tree is asked how it ended by one alone.
type memoryChild struct {
	tree  cxmgr.Tree
	in    *os.File
	ended chan struct{} // closed when the helper ended
	exit  cxmgr.Exit    // how; read after ended
	stop  sync.Once
}

func startMemoryChild(t testing.TB, memory uint64) *memoryChild {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return startMemoryProgram(t, memory, exe, "-test.run=^TestMemoryHelperChild$")
}

func startMemoryProgram(t testing.TB, memory uint64, program string, args ...string) *memoryChild {
	t.Helper()
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		t.Fatal(err)
	}
	tree, err := (CXProcesses{}).Start(cxmgr.Run{
		Name:    "memory-test",
		Program: program,
		Args:    args,
		Dir:     t.TempDir(),
		Stdin:   inR,
		Stdout:  outW,
		Stderr:  outW,
		Memory:  memory,
	})
	_ = inR.Close()
	_ = outW.Close()
	if err != nil {
		_ = inW.Close()
		_ = outR.Close()
		t.Fatalf("starting the helper: %v", err)
	}
	child := &memoryChild{tree: tree, in: inW, ended: make(chan struct{})}
	go func() {
		// What the helper prints goes nowhere, and is read to its end.
		go func() { _, _ = io.Copy(io.Discard, outR) }()
		child.exit = tree.Wait()
		close(child.ended)
	}()
	t.Cleanup(child.stopIt)
	return child
}

// stopIt ends the helper if it runs still, and waits until its end is
// noted. Once.
func (c *memoryChild) stopIt() {
	c.stop.Do(func() {
		_ = c.in.Close()
		_ = c.tree.Kill()
		<-c.ended
	})
}

// endedIn waits howLong for the helper to end, and says how it ended, or
// that it did not.
func (c *memoryChild) endedIn(howLong time.Duration) (cxmgr.Exit, bool) {
	select {
	case <-c.ended:
		return c.exit, true
	case <-time.After(howLong):
		return cxmgr.Exit{}, false
	}
}

// theMemoryEvery makes the memory be read every d, until the test ends.
func theMemoryEvery(t testing.TB, d time.Duration) {
	t.Helper()
	old := memoryEvery
	memoryEvery = d
	t.Cleanup(func() { memoryEvery = old })
}

// TestATreeThatUsesMoreMemoryThanItMayIsEnded: the system keeps no limit
// on the memory of a process, so the tree keeps it.
func TestATreeThatUsesMoreMemoryThanItMayIsEnded(t *testing.T) {
	theMemoryEvery(t, 50*time.Millisecond)
	child := startMemoryChild(t, hogBytes/2)
	exit, ended := child.endedIn(30 * time.Second)
	if !ended {
		t.Fatalf("the helper was not ended in 30 s, and %s", problemOf(child.tree))
	}
	if exit.Signal == "" && exit.Code == 0 {
		t.Fatalf("the helper ended well (%s), and was not ended for its memory", exitText(exit))
	}
	if exit.Err == nil || !strings.Contains(exit.Err.Error(), "bytes of memory") ||
		!strings.Contains(exit.Err.Error(), "it was ended") {
		t.Errorf("the end of the helper says %q; want that it used more memory than it may "+
			"and was ended", exitText(exit))
	}
}

// TestWhatAProgramStartsLaterCountsToo: the group of the process is listed
// at some of the looks alone (listGroupEvery), and what it starts between two
// of them is found at the next one.
func TestWhatAProgramStartsLaterCountsToo(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	theMemoryEvery(t, 50*time.Millisecond)
	child := startMemoryProgram(t, hogBytes/2, sh, "-c",
		`exec 3<&0; sleep 0.3; "$0" '-test.run=^TestMemoryHelperChild$' <&3 & wait`, exe)
	exit, ended := child.endedIn(30 * time.Second)
	if !ended {
		t.Fatalf("the program was not ended in 30 s, and %s", problemOf(child.tree))
	}
	if exit.Err == nil || !strings.Contains(exit.Err.Error(), "it was ended") {
		t.Errorf("the end of the program says %q; want that it was ended for its memory", exitText(exit))
	}
}

// TestATreeWithinItsMemoryIsLeftAlone, and one with no limit asked.
func TestATreeWithinItsMemoryIsLeftAlone(t *testing.T) {
	theMemoryEvery(t, 30*time.Millisecond)
	for _, tt := range []struct {
		name   string
		memory uint64
	}{
		// Far above what the helper takes: with the race detector it takes
		// three times hogBytes, as its memory is instrumented.
		{"under the limit", 6 * hogBytes},
		{"no limit", 0},
	} {
		child := startMemoryChild(t, tt.memory)
		// Read more often than the helper needs to take its memory.
		if exit, ended := child.endedIn(10 * memoryEvery); ended {
			t.Errorf("%s: the helper ended (%s); it was not to", tt.name, exitText(exit))
		}
		if problem := child.tree.Problem(); problem != accountNote() {
			t.Errorf("%s: the process says %q", tt.name, problem)
		}
	}
}

// problemOf is what the tree says of its process.
func problemOf(tree cxmgr.Tree) string { return tree.Problem() }

// exitText is how an exit reads, for what a test says.
func exitText(exit cxmgr.Exit) string {
	return fmt.Sprintf("with the code %d, by the signal %q, with the error %v",
		exit.Code, exit.Signal, exit.Err)
}
