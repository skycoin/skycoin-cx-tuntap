//go:build !android

package lock

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The lock with a stand-in for nft, which keeps one table as nftables does.
// What the rules do is in lock_linux_root_test.go.

// tables stands in for nftables: it has the table that was loaded last.
type tables struct {
	table  string
	refuse error // of the next change
}

var ourTable = regexp.MustCompile(`(?s)delete table inet tuntap\n(.*)$`)

func nftStandsIn(t *testing.T) *tables {
	t.Helper()
	k := &tables{}
	oldBoot := BootFile
	boot := filepath.Join(t.TempDir(), "lock.nft")
	BootFile = func() string { return boot }
	nft = func(rules string, args ...string) (string, error) {
		if args[0] == "list" {
			if k.table == "" {
				return "Error: No such file or directory\n", errors.New("exit status 1")
			}
			return k.table, nil
		}
		if err := k.refuse; err != nil {
			k.refuse = nil
			return "", err
		}
		k.table = ourTable.FindStringSubmatch(rules)[1]
		return "", nil
	}
	setMade("")
	t.Cleanup(func() { nft, BootFile = runNFT, oldBoot; setMade("") })
	return k
}

func bootFileThere(t *testing.T) string {
	t.Helper()
	text, err := os.ReadFile(BootFile())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(text)
}

func wantState(t *testing.T, when string, want State) {
	t.Helper()
	if got, err := (Locker{}).State(); err != nil || got != want {
		t.Errorf("%s the lock is %+v, %v; want %+v", when, got, err, want)
	}
}

func TestTheLockIsPutOnAndOff(t *testing.T) {
	k := nftStandsIn(t)
	wantState(t, "at first", State{AsMade: true})
	if on, err := (Locker{}).Enable(Options{Tunnel: 7}); !on || err != nil {
		t.Fatalf("putting it on: %v, %v", on, err)
	}
	wantState(t, "on,", State{On: true, AsMade: true})
	if text := bootFileThere(t); text != "" {
		t.Errorf("without the kill switch there is a file for the start of the machine: %q", text)
	}
	k.table = strings.Replace(k.table, "\t\toif 7 accept\n", "\t\taccept\n", 1)
	wantState(t, "with a rule of somebody else", State{On: true})
	if on, err := (Locker{}).Disable(); on || err != nil || k.table != "" {
		t.Errorf("taking it off: %v, %v; the table is %q", on, err, k.table)
	}
	wantState(t, "off,", State{AsMade: true})
}

// TestTheKillSwitchHasAFileForTheStart: with it on the file is there, for
// root alone, with rules that name no adapter; and it goes with the switch.
// TestTheCXProcessesAreNotLetThroughForDHCP: their account is one of the system,
// which the rules of DHCP are for.
func TestTheCXProcessesAreNotLetThroughForDHCP(t *testing.T) {
	old := lookUpAccount
	t.Cleanup(func() { lookUpAccount = old })
	for _, c := range []struct {
		is   *user.User
		err  error
		want string
	}{
		{&user.User{Uid: "990"}, nil, "meta skuid < 1000 meta skuid != 990 accept\n"},
		{nil, user.UnknownUserError(CXAccount), "meta skuid < 1000 accept\n"},
		{&user.User{Uid: "0 accept; #"}, nil, "meta skuid < 1000 accept\n"},
	} {
		lookUpAccount = func(name string) (*user.User, error) {
			if name != "tuntap-cx" {
				t.Errorf("%s was looked for", name)
			}
			return c.is, c.err
		}
		if got := strings.Count(ruleset(0, false), "dport 67 "+c.want) + strings.Count(ruleset(0, false), "dport 547 "+c.want); got != 2 {
			t.Errorf("%+v, %v: %d rules of DHCP end with %q; want the two", c.is, c.err, got, c.want)
		}
	}
}

func TestTheKillSwitchHasAFileForTheStart(t *testing.T) {
	k := nftStandsIn(t)
	if _, err := (Locker{}).Enable(Options{Tunnel: 7, Stay: true}); err != nil {
		t.Fatal(err)
	}
	wantState(t, "with the kill switch", State{On: true, Stays: true, AsMade: true})
	text := bootFileThere(t)
	if text != ruleset(0, true) || strings.Contains(text, "oif 7") || strings.Contains(text, "iif 7") {
		t.Errorf("the file for the start is %q", text)
	}
	if info, err := os.Stat(BootFile()); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the file for the start: %v, %v; want the rights 0600", info, err)
	}
	if err := (Locker{}).Rest(); err != nil || strings.Contains(k.table, "if 7 accept") {
		t.Errorf("at rest: %v, and the rules name the adapter that is gone: %q", err, k.table)
	}
	wantState(t, "at rest", State{On: true, Stays: true, AsMade: true})
	if _, err := (Locker{}).Enable(Options{Tunnel: 7}); err != nil {
		t.Fatal(err)
	}
	if text := bootFileThere(t); text != "" {
		t.Errorf("the kill switch is off, and the file for the start is there: %q", text)
	}
}

// TestRestPutsNoLockOn: a lock that is off stays off when the server is gone.
func TestRestPutsNoLockOn(t *testing.T) {
	k := nftStandsIn(t)
	if err := (Locker{}).Rest(); err != nil || k.table != "" {
		t.Errorf("%v, and the table is %q", err, k.table)
	}
}

// TestARefusedChangeSaysWhatIsOn: nftables takes all or nothing, so what was
// on is on.
func TestARefusedChangeSaysWhatIsOn(t *testing.T) {
	k := nftStandsIn(t)
	no := errors.New("no")
	k.refuse = no
	if on, err := (Locker{}).Enable(Options{}); on || !errors.Is(err, no) {
		t.Errorf("with no lock before: %v, %v", on, err)
	}
	if _, err := (Locker{}).Enable(Options{}); err != nil {
		t.Fatal(err)
	}
	k.refuse = no
	if on, err := (Locker{}).Enable(Options{Stay: true}); !on || !errors.Is(err, no) {
		t.Errorf("with a lock before: %v, %v", on, err)
	}
	k.refuse = no
	if on, err := (Locker{}).Disable(); !on || !errors.Is(err, no) {
		t.Errorf("taking it off: %v, %v", on, err)
	}
}

// TestAPartOfALockIsNoLock: a table without one of the three places, or with
// one that lets all through, is not on.
func TestAPartOfALockIsNoLock(t *testing.T) {
	whole := ruleset(7, true)
	if what := readTable(whole); !what.On || !what.Stays {
		t.Fatalf("the whole lock is read as %+v", what)
	}
	for _, hook := range []string{"output", "input", "forward"} {
		open := strings.Replace(whole, "hook "+hook+" priority filter; policy drop;", "hook "+hook+" priority filter; policy accept;", 1)
		if what := readTable(open); open == whole || what.On || what.Stays {
			t.Errorf("with %s open the lock is read as %+v", hook, what)
		}
	}
}

func TestWithoutNftablesTheLockSaysSo(t *testing.T) {
	old := nftPlaces
	nftPlaces = []string{filepath.Join(t.TempDir(), "nft")}
	t.Cleanup(func() { nftPlaces = old })
	oldBoot := BootFile
	boot := filepath.Join(t.TempDir(), "lock.nft")
	BootFile = func() string { return boot }
	t.Cleanup(func() { BootFile = oldBoot })
	if on, err := (Locker{}).Enable(Options{}); on || !errors.Is(err, ErrNoNFT) {
		t.Errorf("putting it on: %v, %v", on, err)
	}
	if on, err := (Locker{}).Disable(); on || err != nil {
		t.Errorf("taking off what cannot be there: %v, %v", on, err)
	}
}
