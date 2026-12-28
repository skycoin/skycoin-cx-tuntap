//go:build darwin || (linux && !android)

package svc

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/lock"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// What the service is on macOS and on Linux alike. The tests need no rights:
// what only root may do is stood in for (systemStandingIn, in svc_darwin_test.go
// and svc_linux_test.go).

// asRoot makes the program take the test for root.
func asRoot(t *testing.T) {
	t.Helper()
	old := admin
	admin = func() bool { return true }
	t.Cleanup(func() { admin = old })
}

// programFiles makes the folder of the programs with tuntap and cx in it,
// and returns the path of tuntap.
func programFiles(t *testing.T, program string) string {
	t.Helper()
	if err := os.MkdirAll(program, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range requiredFiles {
		if err := os.WriteFile(filepath.Join(program, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(program, "tuntap")
}

// theServerAnswers makes serverAnswers say answers.
func theServerAnswers(t *testing.T, answers func() bool) {
	t.Helper()
	old := serverAnswers
	serverAnswers = answers
	t.Cleanup(func() { serverAnswers = old })
}

// fakeStore stands in for the state folder.
type fakeStore struct {
	dir   string
	saved []state.Config
	loads int
}

func (f *fakeStore) Dir() string               { return f.dir }
func (f *fakeStore) Save(c state.Config) error { f.saved = append(f.saved, c); return nil }

func (f *fakeStore) Load() (state.Config, error) { f.loads++; return state.DefaultConfig(), nil }

// TestTheProgramFilesMustBeWhereOnlyRootChangesThem: install runs only
// from the folder of the programs, with cx next to tuntap, and gives the
// folder its rights.
func TestTheProgramFilesMustBeWhereOnlyRootChangesThem(t *testing.T) {
	_, _, program := places(t)
	exe := programFiles(t, program)
	secured := ""
	old := secureProgram
	secureProgram = func(dir string) error { secured = dir; return nil }
	t.Cleanup(func() { secureProgram = old })

	if err := protectProgramFolder(exe); err != nil {
		t.Fatalf("protectProgramFolder: %v", err)
	}
	if secured != program {
		t.Errorf("the rights were given to %q; want %q", secured, program)
	}
	if info, err := os.Stat(filepath.Join(program, cxPrograms)); err != nil || !info.IsDir() {
		t.Errorf("the folder of the .cx files was not made: %v", err)
	}

	// Somewhere else is refused, and says where and how.
	err := protectProgramFolder(filepath.Join(t.TempDir(), "tuntap"))
	if !errors.Is(err, ErrNotInProgramFolder) || !strings.Contains(err.Error(), program) ||
		!strings.Contains(err.Error(), "sudo") {
		t.Errorf("program files somewhere else: %v, want ErrNotInProgramFolder, the folder, and sudo", err)
	}
	// What giving the rights refuses is said.
	secureProgram = func(string) error { return errors.New("not permitted") }
	if err := protectProgramFolder(exe); err == nil || !strings.Contains(err.Error(), "its rights") {
		t.Errorf("the rights cannot be given: %v, want it said", err)
	}
	secureProgram = func(dir string) error { secured = dir; return nil }

	// Without cx: the CX manager could start nothing.
	if err := os.Remove(filepath.Join(program, "cx")); err != nil {
		t.Fatal(err)
	}
	if err := protectProgramFolder(exe); err == nil || !strings.Contains(err.Error(), "cx") {
		t.Errorf("no cx next to tuntap: %v, want it said", err)
	}
}

// TestAFileOfTheSystemIsWrittenWholeOrNotAtAll: the files of the service take
// the place of what was there at once, with the rights of a
// file of the system; when that cannot be, nothing is left behind.
func TestAFileOfTheSystemIsWrittenWholeOrNotAtAll(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "tuntap.plist")
	if err := os.WriteFile(name, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeSystemFile(name, []byte("new")); err != nil {
		t.Fatalf("writeSystemFile: %v", err)
	}
	content, _ := os.ReadFile(name)
	info, _ := os.Stat(name)
	if string(content) != "new" || info.Mode().Perm() != 0o644 {
		t.Errorf("%s holds %q with the mode %v; want the new text and 0644", name, content, info.Mode())
	}
	if left := temps(dir); len(left) != 0 {
		t.Errorf("temporary files are left: %v", left)
	}
	// What cannot take the place of what is there leaves nothing.
	if err := writeSystemFile(dir, []byte("new")); err == nil {
		t.Error("writing over a folder gave no error")
	}
	if left := temps(dir); len(left) != 0 {
		t.Errorf("temporary files are left behind a failure: %v", left)
	}
}

// temps is what is left in dir that a file of the system was written from.
func temps(dir string) []string {
	var left []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			left = append(left, e.Name())
		}
	}
	return left
}

// TestTheConsoleSaysWhenTheServerIsReady: "tuntap run" says that it runs
// and when the server is ready.
func TestTheConsoleSaysWhenTheServerIsReady(t *testing.T) {
	var out strings.Builder
	var called bool
	err := runConsole(&out, func(_ context.Context, ready func()) error {
		if strings.Contains(out.String(), "runs in this console") {
			ready()
			called = true
		}
		return nil
	})
	if err != nil || !called {
		t.Fatalf("runConsole: %v, ready called %v", err, called)
	}
	if !strings.Contains(out.String(), "ready: commands can connect now") {
		t.Errorf("the console says %q; want it to say when the server is ready", out.String())
	}
}

// TestWhatTheGuardTakesAway: the rules, unless the kill switch is on; the
// DNS servers and the CX processes always, and each although another fails.
func TestWhatTheGuardTakesAway(t *testing.T) {
	_, _, did := systemStandingIn(t)
	old := readLock
	t.Cleanup(func() { readLock = old })
	has := func(what string) bool { return strings.Contains(strings.Join(*did, ","), what) }
	for _, c := range []struct {
		name      string
		rules     lock.State
		rulesErr  error
		config    bool
		configErr error
		stays     bool
	}{
		{name: "kill switch off", rules: lock.State{On: true}},
		{name: "kill switch on", rules: lock.State{On: true, Stays: true}, config: true, stays: true},
		{name: "on in the rules alone", rules: lock.State{On: true, Stays: true}, stays: true},
		{name: "on in the file alone", rules: lock.State{On: true}, config: true, stays: true},
		{name: "a file that cannot be read", rules: lock.State{On: true}, configErr: errors.New("broken")},
		{name: "nothing can be read", rulesErr: errors.New("no pf"), configErr: errors.New("broken"), stays: true},
		{name: "pf cannot be read, off in the file", rulesErr: errors.New("no pf")},
	} {
		*did = nil
		readLock = func() (lock.State, error) { return c.rules, c.rulesErr }
		openState = func(string) (stateStore, error) {
			return &killSwitchStore{on: c.config, err: c.configErr}, nil
		}
		if err := cleanAfterServer(); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if has("rules rest") != c.stays {
			t.Errorf("%s: it did %v; want the rules left as they are to be without a server: %v", c.name, *did, c.stays)
		}
		if has("lock") == c.stays || !has("DNS gone") || !has("CX ended") {
			t.Errorf("%s: it took away %v; want the rules to stay: %v, and the rest gone", c.name, *did, c.stays)
		}
	}
	*did = nil
	disableLock = func() (bool, error) { return true, errors.New("pf is stuck") }
	if err := cleanAfterServer(); err == nil || !has("DNS gone") || !has("CX ended") {
		t.Errorf("with a pf that is stuck: %v, and %v; want it said, and the rest gone", err, *did)
	}
}

// killSwitchStore is a config.json that says the kill switch.
type killSwitchStore struct {
	fakeStore
	on  bool
	err error
}

func (s *killSwitchStore) Load() (state.Config, error) {
	return state.Config{KillSwitch: s.on}, s.err
}

// TestWhyTheServiceEndedIsWritten where it is kept, with its time.
func TestWhyTheServiceEndedIsWritten(t *testing.T) {
	var out bytes.Buffer
	old := serviceErrors
	serviceErrors = &out
	t.Cleanup(func() { serviceErrors = old })
	serviceLog(0, 0, "tuntap ended with an error: the disk is full")
	if !strings.HasSuffix(out.String(), " tuntap: tuntap ended with an error: the disk is full\n") ||
		!strings.HasPrefix(out.String(), "20") {
		t.Errorf("it wrote %q", out.String())
	}
}
