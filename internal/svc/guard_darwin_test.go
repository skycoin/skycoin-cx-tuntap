//go:build darwin

package svc

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/lock"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The guard of the service, as a process for real. What it takes away is
// stood in for: it writes a file instead.

const guardChild = "^TestGuardHelperChild$"

// TestGuardHelperChild is the guard, started by the tests here; it does
// nothing when run normally.
func TestGuardHelperChild(t *testing.T) {
	dir := os.Getenv("TUNTAP_TEST_GUARD")
	if dir == "" {
		return
	}
	guardFile = func() string { return filepath.Join(dir, "guard.lock") }
	afterServer = func() error { return os.WriteFile(filepath.Join(dir, "cleaned"), nil, 0o600) }
	if err := runGuard(os.Stdin, os.Stdout); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

// guardsOfTest makes the guards of the test work in a folder of its own.
func guardsOfTest(t *testing.T) (dir string) {
	t.Helper()
	dir = t.TempDir()
	oldCommand, oldFile, oldAgain, oldWait := guardCommand, guardFile, guardAgain, guardWait
	guardCommand = func() (*exec.Cmd, error) {
		cmd := exec.Command(os.Args[0], "-test.run="+guardChild)
		cmd.Env = append(os.Environ(), "TUNTAP_TEST_GUARD="+dir)
		return cmd, nil
	}
	guardFile = func() string { return filepath.Join(dir, "guard.lock") }
	guardAgain = 10 * time.Millisecond
	t.Cleanup(func() { guardCommand, guardFile, guardAgain, guardWait = oldCommand, oldFile, oldAgain, oldWait })
	return dir
}

func isThere(name string) bool { _, err := os.Stat(name); return err == nil }

// TestTheGuardCleansWhenTheServerIsGone, and not before; and end waits until
// the work is done.
func TestTheGuardCleansWhenTheServerIsGone(t *testing.T) {
	dir := guardsOfTest(t)
	cleaned := filepath.Join(dir, "cleaned")

	end, inCharge := keepGuard(t.Context())
	if !inCharge {
		t.Fatal("the guard is not in charge")
	}
	// A second one cannot take charge while the first has it.
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, err := takeCharge(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a second guard took charge: %v", err)
	}
	if isThere(cleaned) {
		t.Error("the guard cleaned while the server runs")
	}
	end()
	if !isThere(cleaned) {
		t.Error("the server ended, and the guard did not clean")
	}
}

// TestTheGuardCleansAfterAServerThatWasKilled: its input ends with the
// server, and the signals that end a server do not end the guard.
func TestTheGuardCleansAfterAServerThatWasKilled(t *testing.T) {
	dir := guardsOfTest(t)
	cmd, err := guardCommand()
	if err != nil {
		t.Fatal(err)
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	ready, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line := make([]byte, len(guardReady))
	if _, err := ready.Read(line); err != nil || string(line) != guardReady {
		t.Fatalf("the guard said %q, %v", line, err)
	}
	for _, s := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP} {
		if err := cmd.Process.Signal(s); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if isThere(filepath.Join(dir, "cleaned")) {
		t.Error("a signal made the guard clean")
	}
	_ = in.Close() // as the kernel does when the server is killed
	if err := cmd.Wait(); err != nil {
		t.Errorf("the guard ended with %v", err)
	}
	if !isThere(filepath.Join(dir, "cleaned")) {
		t.Error("the guard did not clean")
	}
}

// TestAGuardThatEndsIsReplaced: the server has one at all times.
func TestAGuardThatEndsIsReplaced(t *testing.T) {
	guardsOfTest(t)
	started := make(chan *exec.Cmd, 8)
	command := guardCommand
	guardCommand = func() (*exec.Cmd, error) {
		cmd, err := command()
		started <- cmd
		return cmd, err
	}
	end, inCharge := keepGuard(t.Context())
	if !inCharge {
		t.Fatal("the guard is not in charge")
	}
	first := <-started // it is in charge, so it was started
	if err := first.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(20 * time.Second):
		t.Error("no other guard was started")
	}
	end()
}

// TestAServerWithNoGuardRunsAllTheSame, and says it.
func TestAServerWithNoGuardRunsAllTheSame(t *testing.T) {
	guardsOfTest(t)
	guardCommand = func() (*exec.Cmd, error) { return exec.Command("/usr/bin/false"), nil }
	end, inCharge := keepGuard(t.Context())
	if inCharge {
		t.Error("a guard that ended at once is in charge")
	}
	end()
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

// TestAGroupWithMembersIsNotTaken: what they send as root would pass the
// lock (S7-12).
func TestAGroupWithMembersIsNotTaken(t *testing.T) {
	for _, record := range []string{
		"PrimaryGroupID: 497\nGroupMembership: somebody\n",
		"PrimaryGroupID: 497\nNestedGroups:\n ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000046\n",
		"PrimaryGroupID: 501\n",
	} {
		d := newDsclFake()
		d.records["/Groups/"+ownGroupName] = record
		theDscl(t, d)
		if gid, err := ensureOwnGroup(); err == nil {
			t.Errorf("the group %q is taken, as %d", record, gid)
		}
	}
	d := newDsclFake()
	d.records["/Groups/"+ownGroupName] = "No such key: GroupMembership\nNo such key: NestedGroups\nPrimaryGroupID: 497\n"
	theDscl(t, d)
	if gid, err := ensureOwnGroup(); err != nil || gid != 497 {
		t.Errorf("the group as install makes it: %d, %v; want 497", gid, err)
	}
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

// TestTheGroupOfTheServiceIsMadeOnce, and taken away.
func TestTheGroupOfTheServiceIsMadeOnce(t *testing.T) {
	old := dscl
	t.Cleanup(func() { dscl = old })
	gid, made := "", 0
	dscl = func(args ...string) (string, error) {
		switch asked := strings.Join(args, " "); {
		case strings.HasPrefix(asked, ". -read /Groups/_tuntap"):
			if gid == "" {
				return "<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)\n", errors.New("exit status 56")
			}
			return "PrimaryGroupID: " + gid + "\n", nil
		case strings.HasPrefix(asked, ". -list"):
			return "_a 498\n_b 497\n", nil
		case strings.HasPrefix(asked, ". -create /Groups/_tuntap PrimaryGroupID"):
			gid = args[4]
			made++
		case asked == ". -delete /Groups/_tuntap":
			gid = ""
		}
		return "", nil
	}
	for range 2 {
		if got, err := ensureOwnGroup(); err != nil || got != 496 || made != 1 {
			t.Fatalf("the group is %d, %v, made %d times; want 496, once", got, err, made)
		}
	}
	for range 2 {
		if err := deleteOwnGroup(); err != nil || gid != "" {
			t.Errorf("deleteOwnGroup: %v, the group is %q", err, gid)
		}
	}
}

// FuzzWhatTheKernelAndDsclSay: whatever the bytes are, reading them ends.
func FuzzWhatTheKernelAndDsclSay(f *testing.F) {
	f.Add([]byte("UniqueID: 498\nPrimaryGroupID: 498\n"))
	f.Add([]byte("_mdnsresponder   65\n_a b 4294967295\n"))
	f.Add(bytes.Repeat([]byte{1, 0, 0, 0, 2, 0, 0, 0}, 100))
	f.Fuzz(func(t *testing.T, data []byte) {
		userOf(string(data))
		numbersOf(string(data), map[uint32]bool{})
		if n := len(pidsIn(data)); n > len(data)/4 {
			t.Errorf("%d processes are read from %d bytes", n, len(data))
		}
		if n := len(socketsIn(data)); n > len(data)/8 {
			t.Errorf("%d descriptors are read from %d bytes", n, len(data))
		}
		var info [socketInfoSize]byte
		copy(info[:], data)
		tcp, udp := socketIn(&info, 7)
		if tcp != nil && (udp != nil || tcp.state == 0 || tcp.pid != 7) || udp != nil && udp.pid != 7 {
			t.Errorf("a socket is read as %+v and %+v", tcp, udp)
		}
	})
}
