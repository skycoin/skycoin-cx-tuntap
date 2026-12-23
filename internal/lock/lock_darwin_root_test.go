//go:build darwin

package lock

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/roottest"
)

// What only root can do, for real (roottest): the anchor is put into pf
// of this machine, the lock goes on and off, and the anchor goes out
// again. The main ruleset of pf is the real one, /etc/pf.conf; what it
// was is put back. A machine with the service of tuntap on it is left
// alone: the test would take the anchor out.

// internet is an address to try a connection to: the lock refuses the
// connection before the internet is asked.
const internet = "1.1.1.1:80"

// TestTheLockGoesOnAndOffInPfAsRoot: "tuntap install" makes the anchor
// known to pf; the lock lets root's connections through and refuses those
// of another account at once; with the kill switch on the rules that need
// no adapter are what a boot loads; off, and uninstalled, nothing of the
// lock is left in the system.
func TestTheLockGoesOnAndOffInPfAsRoot(t *testing.T) {
	roottest.Asked(t)
	pf := func(arg ...string) roottest.Says { return roottest.Tool(pfctlTool, arg...) }
	if main := pf("-sr"); main.Err == nil && strings.Contains(main.Out, `anchor "`+Anchor+`"`) {
		t.Skip("the lock of tuntap is installed on this machine: the test would take it out")
	}
	before := roottest.OfFile(mainRules)
	if before.Err != nil {
		t.Fatal(before.Err)
	}
	wasOn := strings.Contains(pf("-s", "info").Out, "Status: Enabled")
	// The file of the anchor is one of the test, in one folder of the test.
	// The main ruleset is the real one, and goes back to what it was.
	// (With a new folder at every ask, the file that install wrote and
	// the one the main ruleset named were two: pfctl found none. So it
	// went on 21 December 2026.)
	oldAt := anchorAt
	folder := t.TempDir()
	anchorAt = func() string { return filepath.Join(folder, "pf.conf") }
	t.Cleanup(func() {
		anchorAt = oldAt
		if err := (Locker{}).Uninstall(); err != nil {
			t.Error(err)
		}
		if after := roottest.OfFile(mainRules); after.Err != nil || after.Out != before.Out {
			if err := os.WriteFile(mainRules, []byte(before.Out), 0o644); err != nil {
				t.Error(err)
			}
			pf("-f", mainRules).Ran(t, "making pf read the main ruleset again")
		}
	})

	l := Locker{}
	if err := l.Install(); err != nil {
		t.Fatalf("install: %v", err)
	}
	pf("-sr").Has(t, "pf after the install", `anchor "`+Anchor+`"`)
	roottest.OfFile(mainRules).Has(t, "the main ruleset",
		`anchor "`+Anchor+`"`, `load anchor "`+Anchor+`" from "`)
	roottest.OfFile(anchorAt()).Empty(t, "the file of the anchor")
	if info, err := os.Stat(anchorAt()); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the file of the anchor: %v, %v; want the rights 0600", err, info)
	}

	// On, with no adapter: nothing goes through but what the rules permit.
	on, err := l.Enable(Options{})
	if err != nil || !on {
		t.Fatalf("the lock is on: %v, %v; want on, nil", on, err)
	}
	what, err := l.State()
	if err != nil || !what.On || !what.AsMade || what.Stays {
		t.Errorf("the state of the lock is %+v, %v; want on, as made, and not staying", what, err)
	}
	pf("-s", "info").Has(t, "pf", "Status: Enabled")
	// pfctl prints the user of a rule by its number and not by its name:
	// "user = 0" for root, with the state it keeps.
	pf("-a", Anchor, "-sr").Has(t, "the rules of the lock",
		"block drop out quick inet all", "block drop in quick inet all", "user = 0", "keep state")

	// A connection of another account does not get through the lock. It is
	// refused at once only when pf answers the blocked packet with a
	// reset, and pf does that only for a packet whose checksum it could
	// check (pf_test_rule in XNU): the machine leaves the checksum of
	// what it sends to its network card, and so the connection waits for
	// its time-out instead (macOS 27.2, 21 December 2026). Either way it
	// does not get through; which one it was is said.
	started := time.Now()
	out, err := asNobody("/usr/bin/nc", "-zv", "-G", "5", "1.1.1.1", "80")
	took := time.Since(started)
	if err == nil {
		t.Fatalf("a program of nobody reached %s through the lock (%q)", internet, out)
	}
	if !strings.Contains(out, "refused") && !strings.Contains(out, "timed out") {
		t.Fatalf("a program of nobody could not try to reach %s: %v, %q", internet, err, out)
	}
	t.Logf("a connection of nobody: refused at once %v, after %v (%s)",
		roottest.Refused(err), took.Round(time.Millisecond), strings.TrimSpace(out))
	// One of root goes through the lock: the internet answers it, or does
	// not answer in time; the lock does not refuse it.
	conn, err := net.DialTimeout("tcp", internet, 3*time.Second)
	if conn != nil {
		_ = conn.Close()
	}
	if roottest.Refused(err) {
		t.Errorf("a connection of root to %s was refused: the rules that let root through "+
			"did not", internet)
	}

	// With a group of the service, a program of root goes through in that
	// group alone. The number is one that no group of the machine has to have:
	// pf compares numbers.
	const group = 499
	OnlyGroup(group)
	t.Cleanup(func() { OnlyGroup(0) })
	if on, err := l.Enable(Options{}); err != nil || !on {
		t.Fatalf("the lock with the group is on: %v, %v; want on, nil", on, err)
	}
	if what, err := l.State(); err != nil || !what.On || !what.AsMade {
		t.Errorf("the state of the lock with the group is %+v, %v; want on, as made", what, err)
	}
	outside, outsideErr := asRootOf(0, "/usr/bin/nc", "-zv", "-G", "5", "1.1.1.1", "80")
	if outsideErr == nil {
		t.Errorf("a program of root outside the group reached %s through the lock (%q)", internet, outside)
	}
	// Whether the internet is there was seen above, by the connection of root.
	inside, insideErr := asRootOf(group, "/usr/bin/nc", "-zv", "-G", "5", "1.1.1.1", "80")
	if conn != nil && insideErr != nil {
		t.Errorf("a program of root in the group did not reach %s: %v, %q", internet, insideErr, inside)
	}
	t.Logf("root outside the group: %v; in it: %v (the internet was there: %v)", outsideErr, insideErr, conn != nil)
	OnlyGroup(0)

	// With the kill switch on, the rules stay, and a boot loads those
	// that need no adapter.
	if on, err := l.Enable(Options{Stay: true}); err != nil || !on {
		t.Fatalf("the lock with the kill switch is on: %v, %v", on, err)
	}
	if what, err := l.State(); err != nil || !what.On || !what.Stays || !what.AsMade {
		t.Errorf("the state of the lock is %+v, %v; want on, staying, as made", what, err)
	}
	roottest.OfFile(anchorAt()).Has(t, "the file of a boot", "block drop out quick inet all")

	// Off.
	if on, err := l.Disable(); err != nil || on {
		t.Fatalf("the lock is off: %v, %v; want off, nil", on, err)
	}
	if what, err := l.State(); err != nil || what.On {
		t.Errorf("the state of the lock is %+v, %v; want off", what, err)
	}
	roottest.OfFile(anchorAt()).Empty(t, "the file of a boot after the lock went off")
	if !wasOn {
		pf("-s", "info").Has(t, "pf after the lock went off", "Status: Disabled")
	}

	// And out: nothing of the lock is left in the system.
	if err := l.Uninstall(); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	pf("-sr").HasNot(t, "pf after the uninstall", Anchor)
	roottest.OfFile(mainRules).HasNot(t, "the main ruleset", Anchor)
	roottest.OfFile(anchorAt()).Gone(t, "the file of the anchor")
}

// asNobody runs the tool name as nobody, and gives what it printed.
func asNobody(name string, arg ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, arg...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	roottest.AsNobody(cmd)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// asRootOf runs the tool name as root with the group gid, and gives what it
// printed.
func asRootOf(gid uint32, name string, arg ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, arg...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 0, Gid: gid}}
	out, err := cmd.CombinedOutput()
	return string(out), err
}
