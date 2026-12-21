//go:build darwin

package roottest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestTheMachineIsHeldByOneTestAtATime: while one test holds the machine
// another does not get it, and it does once the first let go. The file of
// the lock is one of the test, for the real one is of root.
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
		!strings.Contains(err.Error(), "another test that needs root holds the machine") {
		t.Errorf("while another test holds the machine: %v; want that it is said", err)
	}
	if took := time.Since(started); took < 150*time.Millisecond {
		t.Errorf("the second test gave up after %v; it was to wait", took)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := holdMachine(second, time.Second); err != nil {
		t.Errorf("after the first test let go: %v; want the machine", err)
	}
	// What is not a file of this system says so, and does not wait.
	if err := holdMachine(nil, time.Second); err == nil || !strings.Contains(err.Error(), "keeping the machine") {
		t.Errorf("with no file: %v; want an error that says so at once", err)
	}
}
