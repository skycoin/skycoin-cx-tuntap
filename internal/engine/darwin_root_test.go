//go:build darwin

package engine

import (
	"context"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/device"
	"github.com/skycoin/skycoin-cx-tuntap/internal/lock"
	"github.com/skycoin/skycoin-cx-tuntap/internal/roottest"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// What only root can do, for real (roottest): the engine brings the
// adapter up with the tools of the system, and down again; under capture
// the routes to everything are on the adapter and the network lock is on.
// What the system says of it is read with its own tools.
//
// The second test cuts the machine off from the network for as long as
// the capture is on, some seconds: run it at the Mac. A machine with the
// service of tuntap on it is left alone by it.

// newRootEngine is an engine with everything real: the adapter, the
// network, the stack and the lock. Its folder is one of the test, made as
// the server makes it, and its config.json is the default one as change
// makes it.
func newRootEngine(t *testing.T, change func(*state.Config)) (e *Engine, logs *syncBuffer) {
	t.Helper()
	roottest.Asked(t)
	// A folder that is not there yet: state.Open makes it as install makes
	// the state folder, with the rights 0711. (A folder of t.TempDir has
	// 0755, and is refused: the first run of these tests, 21 December
	// 2026, said that the state folder "lets other accounts in".)
	store, err := state.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := state.DefaultConfig()
	if change != nil {
		change(&cfg)
	}
	if err := store.Save(cfg); err != nil {
		t.Fatal(err)
	}
	logs = &syncBuffer{}
	e, err = New(Options{Store: store, Logger: log.New(logs, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.cx.Close(); err != nil {
			t.Errorf("closing the CX manager: %v", err)
		}
		e.stopAdapter()
		e.watchers.Wait()
		if t.Failed() {
			t.Logf("the log of the engine:\n%s", logs.String())
		}
	})
	return e, logs
}

// wayTo says which adapter the system sends address by: as "route -n
// get" says of it.
func wayTo(t *testing.T, address string) string {
	t.Helper()
	said := roottest.Tool("/sbin/route", "-n", "get", address)
	said.Ran(t, "the way to "+address)
	for line := range strings.Lines(said.Out) {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "interface: "); ok {
			return strings.TrimSpace(value)
		}
	}
	t.Errorf("the way to %s names no interface:\n%s", address, said.Out)
	return ""
}

// halfRoutes says how many routes to a half of everything (a network of
// one bit) the table has that name the adapter. They are what capture
// puts on: 0.0.0.0/1 and 128.0.0.0/1, as netstat writes them, "0/1" and
// "128.0/1".
func halfRoutes(t *testing.T, adapter string) int {
	t.Helper()
	table := roottest.Tool("/usr/sbin/netstat", "-rn", "-f", "inet")
	table.Ran(t, "the table of the routes")
	n := 0
	for line := range strings.Lines(table.Out) {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] == "default" || !strings.HasSuffix(fields[0], "/1") {
			continue
		}
		if slices.Contains(fields[1:], adapter) {
			n++
		}
	}
	return n
}

// TestTheAdapterComesUpAndGoesDownAsRoot: "up" makes a utun with its
// address, its MTU, the route of its network and its DNS servers; "down"
// takes it away, and nothing of it stays in the system.
func TestTheAdapterComesUpAndGoesDownAsRoot(t *testing.T) {
	roottest.Asked(t)
	// A DNS server outside the network of the adapter and reached by a
	// route, as config.json insists: in the network of the adapter nothing
	// answers it, and with no route it would be asked around the adapter
	// under capture. So the file is one that can capture: the route to
	// everything, and the network of the adapter next to it. (The runs of
	// 21 December 2026 named a server in the network of the adapter, then
	// one in no route, then one in a network that is the adapter's when
	// there is no route to everything: all three were refused.) Capture is
	// off in this test: its routes come with the second one.
	const dns = "192.0.2.53"
	e, _ := newRootEngine(t, func(cfg *state.Config) {
		cfg.Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), cfg.Routes[0]}
		cfg.DNS = []netip.Addr{netip.MustParseAddr(dns)}
	})
	ctx := context.Background()
	if err := e.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	st := e.Status()
	if st.State != api.StateUp || st.Adapter != device.Name || st.Capture {
		t.Fatalf("after up the status is %+v; want up, with the adapter %q, and no capture", st, device.Name)
	}
	// macOS names its adapters itself: the status says the name that was
	// asked for, and the system has a utun with a number.
	name, err := e.device().Name()
	if err != nil || !strings.HasPrefix(name, "utun") {
		t.Fatalf("the adapter is named %q, %v; want a utun", name, err)
	}
	roottest.Tool("/sbin/ifconfig", name).Has(t, "the adapter, as ifconfig says of it",
		"UP,POINTOPOINT,RUNNING", "inet 10.10.0.2", "netmask 0xffffffff", "mtu 1420")
	// The route of the network of the adapter, as its two halves: what
	// goes to the network comes out of the adapter, both halves of it.
	for _, address := range []string{"10.10.0.5", "10.10.0.200"} {
		if way := wayTo(t, address); way != name {
			t.Errorf("the way to %s is %q; want %s, the adapter", address, way, name)
		}
	}
	// And nothing else does: no route to a half of everything is on the
	// adapter, as capture is off.
	if n := halfRoutes(t, name); n != 0 {
		t.Errorf("%d routes to a half of everything are on the adapter, and capture is off", n)
	}
	roottest.Tool("/sbin/ping", "-c", "1", "-t", "3", "10.10.0.2").Ran(t,
		"a ping of the address of the machine on the adapter")
	// The DNS servers are the first resolver of the machine while the
	// adapter is up.
	roottest.Tool("/usr/sbin/scutil", "--dns").Has(t, "the resolvers of the machine",
		"nameserver[0] : "+dns)

	if err := e.Down(ctx); err != nil {
		t.Fatalf("down: %v", err)
	}
	if st := e.Status(); st.State != api.StateDown || st.Adapter != "" {
		t.Errorf("after down the status is %+v; want down, with no adapter", st)
	}
	// A utun goes with the process that has it: it is not there any more,
	// and neither are its routes.
	if still := roottest.Tool("/sbin/ifconfig", name); still.Err == nil {
		t.Errorf("the adapter is still there after down:\n%s", still.Out)
	}
	if way := wayTo(t, "10.10.0.5"); way == name {
		t.Error("what goes to the network of the adapter still comes out of it after down")
	}
	roottest.Tool("/usr/sbin/scutil", "--dns").HasNot(t, "the resolvers of the machine after down", dns)
}

// TestCaptureAndTheLockGoOnAndOffAsRoot: "capture on" puts the routes to
// everything on the adapter and the network lock on. A connection of the
// machine comes to tuntap, and the lists say what becomes of it: refused
// while they name it not, let through to the internet when they do.
// "capture off" takes both off.
func TestCaptureAndTheLockGoOnAndOffAsRoot(t *testing.T) {
	roottest.Asked(t)
	if roottest.ServiceInstalled() {
		t.Skip("the service of tuntap is installed on this machine: the test would take its lock out")
	}
	// The lock needs the folder of the state folder of the machine for its
	// file: made when there is none, and taken away at the end when the
	// test made it, with the lines of the anchor in pf.conf.
	folder := state.DefaultDir()
	_, err := os.Stat(folder)
	made := os.IsNotExist(err)
	if made {
		if err := os.MkdirAll(folder, 0o711); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		if err := (lock.Locker{}).Uninstall(); err != nil {
			t.Error(err)
		}
		if made {
			if err := os.Remove(folder); err != nil {
				t.Error(err)
			}
		}
	})

	e, _ := newRootEngine(t, nil)
	ctx := context.Background()
	if err := e.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	name, err := e.device().Name()
	if err != nil || !strings.HasPrefix(name, "utun") {
		t.Fatalf("the adapter is named %q, %v; want a utun", name, err)
	}
	if err := e.Capture(ctx, true); err != nil {
		t.Fatalf("capture on: %v", err)
	}
	st := e.Status()
	if !st.Capture || len(st.Routes) < 2 {
		t.Errorf("after capture on the status is %+v; want capture, with the routes to everything", st)
	}
	// Both halves of everything: what goes to an address of either comes
	// out of the adapter now.
	if n := halfRoutes(t, name); n != 2 {
		t.Errorf("%d routes to a half of everything are on the adapter; want two, 0/1 and 128.0/1", n)
	}
	for _, address := range []string{"1.1.1.1", "193.0.0.1"} {
		if way := wayTo(t, address); way != name {
			t.Errorf("under capture the way to %s is %q; want %s, the adapter", address, way, name)
		}
	}
	what, err := (lock.Locker{}).State()
	if err != nil || !what.On || !what.AsMade {
		t.Errorf("the lock is %+v, %v; want on, as made", what, err)
	}
	roottest.Tool("/sbin/pfctl", "-a", lock.Anchor, "-sr").Has(t, "the rules of the lock", " on "+name+" ")

	// A connection of the machine comes to tuntap: the lists name it not,
	// and it is refused, as root's own is.
	try := func() error {
		conn, err := net.DialTimeout("tcp", "1.1.1.1:80", 4*time.Second)
		if conn != nil {
			return conn.Close()
		}
		return err
	}
	if err := try(); !roottest.Refused(err) {
		t.Errorf("under capture, with nothing allowed, a connection got %v; want that it is refused", err)
	}
	var denied bool
	for _, c := range e.Conns() {
		if c.Direction == api.DirectionOut && c.Verdict == api.VerdictDeny {
			denied = true
		}
	}
	if !denied {
		t.Errorf("\"conns\" does not show the connection that was refused: %+v", e.Conns())
	}

	// Allowed, it goes on by the network card: the internet answers it,
	// or does not answer where there is none. It is not refused by tuntap.
	if err := e.AddRule(ctx, api.ListAllow, "0.0.0.0/0"); err != nil {
		t.Fatalf("allowing every address: %v", err)
	}
	err = try()
	if roottest.Refused(err) {
		t.Errorf("under capture, with every address allowed, a connection was refused: %v", err)
	} else if err != nil {
		t.Logf("a connection that tuntap sent on was not answered (%v): the internet is not "+
			"reached from here, or not in time", err)
	}

	if err := e.Capture(ctx, false); err != nil {
		t.Fatalf("capture off: %v", err)
	}
	if st := e.Status(); st.Capture {
		t.Errorf("after capture off the status is %+v; want no capture", st)
	}
	if n := halfRoutes(t, name); n != 0 {
		t.Errorf("%d routes to a half of everything are still on the adapter after capture off", n)
	}
	if what, err := (lock.Locker{}).State(); err != nil || what.On {
		t.Errorf("the lock is %+v, %v; want off", what, err)
	}
	if err := e.Down(ctx); err != nil {
		t.Fatalf("down: %v", err)
	}
}
