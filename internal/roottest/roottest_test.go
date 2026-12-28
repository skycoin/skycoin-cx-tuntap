//go:build darwin || (linux && !android)

package roottest

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestTheMachineIsHeldByOneTestAtATime: while one program holds the
// machine another does not get it, and it does once the first let go. The
// file of the lock is one of the test, for the real one is of root.
func TestTheMachineIsHeldByOneTestAtATime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	open := func() *os.File {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	first := open()
	defer first.Close()
	if err := holdMachine(first, time.Second); err != nil {
		t.Fatalf("holding the machine: %v", err)
	}
	second := open()
	defer second.Close()
	started := time.Now()
	if err := holdMachine(second, 150*time.Millisecond); err == nil ||
		!strings.Contains(err.Error(), "another program of the tests that need root holds the machine") {
		t.Errorf("while another holds the machine: %v; want that it is said", err)
	}
	if took := time.Since(started); took < 150*time.Millisecond {
		t.Errorf("the second gave up after %v; it was to wait", took)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := holdMachine(second, time.Second); err != nil {
		t.Errorf("after the first let go: %v; want the machine", err)
	}
	// What is not a file of this system says so, and does not wait.
	if err := holdMachine(nil, time.Second); err == nil || !strings.Contains(err.Error(), "keeping the machine") {
		t.Errorf("with no file: %v; want an error that says so at once", err)
	}
}

// TestAskedAgainSaysNothingMore: the machine is kept by the program, once.
// A test and the helper it calls may both ask (Asked calls theMachine).
func TestAskedAgainSaysNothingMore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	oldOpen, oldMachine := openMachine, machine
	t.Cleanup(func() { openMachine, machine = oldOpen, oldMachine })
	machine = nil
	openMachine = func() (*os.File, error) {
		return os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	}
	if err := theMachine(openMachine, time.Second); err != nil {
		t.Fatalf("keeping the machine: %v", err)
	}
	// Another program does not get it while this one has it.
	other, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := holdMachine(other, 100*time.Millisecond); err == nil {
		t.Error("another program got the machine while this program has it")
	}
	// Asked again, at once and without waiting: a test and its helper.
	started := time.Now()
	if err := theMachine(func() (*os.File, error) {
		t.Error("the file of the lock was opened again")
		return nil, errors.New("not to come here")
	}, time.Second); err != nil {
		t.Errorf("asked again: %v; want nothing more to be made", err)
	}
	if took := time.Since(started); took > 50*time.Millisecond {
		t.Errorf("asked again took %v; want nothing waited for", took)
	}
	// When the file cannot be had, it is said, and nothing is kept.
	machine = nil
	if err := theMachine(func() (*os.File, error) { return nil, errors.New("no file") },
		time.Second); err == nil || !strings.Contains(err.Error(), "opening the file of the lock") ||
		machine != nil {
		t.Errorf("with no file of the lock: %v, kept %v; want that it is said, and nothing kept", err, machine)
	}
}
