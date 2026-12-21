//go:build darwin

// Package roottest is for the tests that need the rights of root on macOS
// (playbook, M7): they say when such a test is to be skipped, and give
// what it needs.
//
// The tests run when TUNTAP_SERVICE_TEST is set and the test is root:
//
//	export TUNTAP_SERVICE_TEST=1
//	sudo -E env PATH="$PATH" go test -p 1 -run AsRoot -v ./...
//
// They change what is on the machine while they run, and put it back. Run
// them at the Mac: some cut the machine off from the network for a moment.
// A machine with the service of tuntap on it is left alone by those that
// would take the service out.
//
// Run them one package at a time, with -p 1: "go test" runs the packages
// in parallel otherwise, and the tests of two packages change the same
// things, the anchor of the lock in pf above all. Asked holds a lock of
// the machine for the test all the same (theMachine), so that two of them
// never run at the same time, however they are started.
package roottest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// servicePlist is where install puts the service (package svc).
const servicePlist = "/Library/LaunchDaemons/com.skycoin.tuntap.plist"

// Asked skips the test unless it is asked for and runs as root. A test that
// runs holds the machine until it ends (theMachine): no other test that
// needs root runs with it.
func Asked(t testing.TB) {
	t.Helper()
	if os.Getenv("TUNTAP_SERVICE_TEST") == "" {
		t.Skip("it runs only when TUNTAP_SERVICE_TEST is set: it changes what is " +
			"on this machine while it runs")
	}
	if os.Geteuid() != 0 {
		t.Skip("it needs root: run the tests with sudo")
	}
	t.Cleanup(theMachine(t))
}

// machineLock is the file by which the tests that need root keep the
// machine to one of them at a time. It is of root alone: no other account
// makes it first. It is empty, and goes when the machine is started again.
const machineLock = "/var/run/tuntap-as-root.lock"

// machineWait is how long a test waits for the machine, when another holds
// it. A test takes a minute at most, and one that crashed lets go at once:
// the lock goes with its process.
var machineWait = 5 * time.Minute

// theMachine keeps every other test that needs root from running while
// this one does, and gives what lets go at the end.
//
// The tests change what is on the machine: the rules of the lock in the
// anchor of pf, the references by which pf is enabled, /etc/pf.conf, the
// folder of the state, the service of launchd, the account of the CX
// processes. "go test" runs the packages in parallel, so without the lock
// the test of one package undid what that of another had just made: on
// 21 December 2026 the test of the engine, ending, took the rules out of
// the anchor while the test of the lock was asking whether a connection of
// another account is refused, and it went through.
//
// The lock is one of the system (flock): it goes with the process, so a
// test that crashes holds the machine no longer than it lives.
func theMachine(t testing.TB) (letGo func()) {
	t.Helper()
	f, err := os.OpenFile(machineLock, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatalf("opening %s: %v", machineLock, err)
	}
	if err := holdMachine(f, machineWait); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	return func() { _ = f.Close() }
}

// holdMachine keeps the machine by f, which is open on the file of the
// lock: it waits for wait when another test holds it, and says so when
// that goes on longer. The lock goes when f is closed.
func holdMachine(f *os.File, wait time.Duration) error {
	for deadline := time.Now().Add(wait); ; {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return fmt.Errorf("keeping the machine to this test: %w", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("another test that needs root holds the machine for more than %v", wait)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// ServiceInstalled says whether the service of tuntap is installed on
// this machine. A test that would take it out skips then.
func ServiceInstalled() bool {
	_, err := os.Stat(servicePlist)
	return err == nil
}

// nobody is the account "nobody" of the system, which may do nothing of
// tuntap: its number is -2, as the system has it.
const nobody = 4294967294

// AsNobody makes cmd run as nobody.
func AsNobody(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: nobody, Gid: nobody}}
}

// OpenToAll makes a folder of the test that every account may pass through
// and read, as the folders of the system are: under /private/tmp, by root,
// and no other account can put anything in it. It goes when the test ends.
func OpenToAll(t testing.TB) string {
	t.Helper()
	root, err := os.MkdirTemp("/private/tmp", "tuntap-as-root-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error(err)
		}
	})
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

// Says is what a tool of the system said, and what went wrong with it.
type Says struct {
	Out string
	Err error
}

// Tool runs a tool of the system, by its full path, and gives what it
// printed. Nothing of the environment is passed on, as the service asks
// for its tools.
func Tool(name string, arg ...string) Says {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, arg...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C"}
	out, err := cmd.CombinedOutput()
	return Says{Out: string(out), Err: err}
}

// OfFile is what the file name holds, and what went wrong with reading it.
func OfFile(name string) Says {
	out, err := os.ReadFile(name)
	return Says{Out: string(out), Err: err}
}

// Ran fails the test when the tool did not run.
func (s Says) Ran(t testing.TB, what string) {
	t.Helper()
	if s.Err != nil {
		t.Errorf("%s: %v\n%s", what, s.Err, s.Out)
	}
}

// Has fails the test unless the tool ran and printed every one of the
// words.
func (s Says) Has(t testing.TB, what string, words ...string) {
	t.Helper()
	s.Ran(t, what)
	for _, word := range words {
		if !strings.Contains(s.Out, word) {
			t.Errorf("%s: %q is not in what the system says of it:\n%s", what, word, s.Out)
		}
	}
}

// HasNot fails the test unless the tool ran and printed none of the words.
func (s Says) HasNot(t testing.TB, what string, words ...string) {
	t.Helper()
	s.Ran(t, what)
	for _, word := range words {
		if strings.Contains(s.Out, word) {
			t.Errorf("%s: %q is in what the system says of it, and is not to be:\n%s", what, word, s.Out)
		}
	}
}

// Empty fails the test unless the file is there and holds nothing.
func (s Says) Empty(t testing.TB, what string) {
	t.Helper()
	if s.Err != nil || s.Out != "" {
		t.Errorf("%s holds %q, %v; want nothing", what, s.Out, s.Err)
	}
}

// Gone fails the test unless there is no such file.
func (s Says) Gone(t testing.TB, what string) {
	t.Helper()
	if !os.IsNotExist(s.Err) {
		t.Errorf("%s is still there: %v", what, s.Err)
	}
}

// Refused says whether err is that a connection was refused, at once:
// as the lock says it of a connection of TCP that is not let through.
func Refused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}
