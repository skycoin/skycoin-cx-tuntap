//go:build darwin

package svc

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

// The memory of a process on macOS, read from the kernel and watched; and
// account.cx, the stand-in that says which account it runs as.

// standInAccount is account.cx on macOS: the process says which account it
// runs as, and tries what its arguments name, as on Windows. Each argument
// is "what=where":
//
//	read=<file>      read the file
//	write=<file>     make the file, and write in it
//	list=<folder>    read the names in the folder
//	socket=<path>    open the Unix socket
//	process=<pid>    ask the kernel for the memory of the process, and
//	                 send it a signal
//	dial=<address>   make a connection of TCP
//	run=<shell>      start the shell with a command, and wait for it
//
// It prints a line for each: "<what> <where>: let" or "<what> <where>:
// refused: <why>". The test reads the lines from the log of the instance.
func standInAccount(tries []string) int {
	fmt.Printf("user %d %d\n", os.Getuid(), os.Getgid())
	groups, _ := os.Getgroups()
	fmt.Println("groups " + strings.Trim(strings.Join(strings.Fields(fmt.Sprint(groups)), ","), "[]"))
	say := func(what, where string, err error) {
		if err != nil {
			fmt.Printf("%s %s: refused: %v\n", what, where, err)
			return
		}
		fmt.Printf("%s %s: let\n", what, where)
	}
	for _, try := range tries {
		what, where, _ := strings.Cut(try, "=")
		var err error
		switch what {
		case "read":
			_, err = os.ReadFile(where)
		case "write":
			err = os.WriteFile(where, []byte("written by a CX process"), 0o600)
		case "list":
			_, err = os.ReadDir(where)
		case "socket":
			var conn net.Conn
			if conn, err = net.Dial("unix", where); err == nil {
				_ = conn.Close()
			}
		case "process":
			pid, perr := strconv.Atoi(where)
			if perr != nil {
				say(what, where, perr)
				break
			}
			_, err = residentOf(pid)
			say(what, where+" to read its memory", err)
			err = syscall.Kill(pid, 0)
			say(what, where+" to signal it", err)
			continue
		case "dial":
			var conn net.Conn
			if conn, err = net.DialTimeout("tcp", where, 5*time.Second); err == nil {
				_ = conn.Close()
			}
		case "run":
			var out []byte
			if out, err = exec.Command(where, "-c", "echo ran").CombinedOutput(); err == nil &&
				!strings.Contains(string(out), "ran") {
				err = fmt.Errorf("it printed %q", out)
			}
		default:
			fmt.Println("account.cx knows no " + what)
			return 6
		}
		say(what, where, err)
	}
	fmt.Println("account done")
	return 0
}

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
	// A process that is not there. The number is above what the system
	// gives: pids are below 100000.
	if _, err := residentOf(2000000000); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("the memory of a process that is not there: %v; want ESRCH", err)
	}
}

// TestTheMemoryOfAGroupIsAddedUp: what a process starts counts too.
func TestTheMemoryOfAGroupIsAddedUp(t *testing.T) {
	child := exec.Command("/bin/sh", "-c", "/bin/sleep 60 & wait")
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
	if both, err := residentOfGroup(pgid); err != nil || both <= alone {
		t.Errorf("the group uses %d bytes, %v, and its first process %d; want more", both, err, alone)
	}
	if _, err := residentOfGroup(2000000000); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("the memory of a group that is not there: %v; want ESRCH", err)
	}
}

// TestTheProcessesOfAnAccountAreFound: this process is one of its account,
// and no process of root is.
func TestTheProcessesOfAnAccountAreFound(t *testing.T) {
	pids, err := processesOf(uint32(os.Geteuid()))
	if err != nil || !slices.Contains(pids, os.Getpid()) || slices.Contains(pids, 1) {
		t.Errorf("the processes of this account: %d of them, %v; want this one in it, and not launchd", len(pids), err)
	}
	if pids, err := processesOf(3999999999); err != nil || len(pids) != 0 {
		t.Errorf("the processes of an account that is not there: %v, %v; want none", pids, err)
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
		Program: exe,
		Args:    []string{"-test.run=^TestMemoryHelperChild$"},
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

// TestATreeThatUsesMoreMemoryThanItMayIsEnded: macOS keeps no limit on the
// memory of a process, so the tree keeps it.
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
