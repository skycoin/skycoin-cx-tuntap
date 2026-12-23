//go:build darwin

package engine

import (
	"bytes"
	"context"
	"fmt"
	"io"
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
	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg"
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

// everything4 is what capture puts on the adapter for IPv4, as netstat
// writes it: 1.0.0.0/8, 2.0.0.0/7 and so on to 128.0.0.0/1.
var everything4 = []string{"1", "2/7", "4/6", "8/5", "16/4", "32/3", "64/2", "128.0/1"}

// routesToEverything says how many of everything4 the table has that
// name the adapter.
func routesToEverything(t *testing.T, adapter string) int {
	t.Helper()
	table := roottest.Tool("/usr/sbin/netstat", "-rn", "-f", "inet")
	table.Ran(t, "the table of the routes")
	n := 0
	for line := range strings.Lines(table.Out) {
		fields := strings.Fields(line)
		if len(fields) < 4 || !slices.Contains(everything4, fields[0]) {
			continue
		}
		if slices.Contains(fields[1:], adapter) {
			n++
		}
	}
	return n
}

// resolvers is what the system says of its resolvers (scutil --dns): the
// lines that name a DNS server, those of the machine and those of a scope.
// On macOS the DNS servers of the adapter are the default resolver of the
// whole machine (netcfg), so "up" without capture is to leave these as
// they were, and the capture is to put its own first. The rest of what
// scutil says is not compared: a line of it says whether the way to a
// server is there, and the system finds that again when the routes change.
func resolvers(t *testing.T) []string {
	t.Helper()
	said := roottest.Tool("/usr/sbin/scutil", "--dns")
	said.Ran(t, "the resolvers of the machine")
	var lines []string
	for line := range strings.Lines(said.Out) {
		if strings.Contains(line, "nameserver[") {
			lines = append(lines, strings.TrimSpace(line))
		}
	}
	return lines
}

// resolversAgain waits until what the system says of its resolvers is
// what it was, and says so when that does not happen in time.
func resolversAgain(t *testing.T, before []string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		now := resolvers(t)
		if slices.Equal(now, before) {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("the DNS servers the machine is to ask are not what they were before. Before: %q\nNow: %q",
				before, now)
			return
		}
	}
}

// TestTheAdapterComesUpAndGoesDownAsRoot: "up" makes a utun with its
// address, its MTU and the route of its network, and touches no resolver;
// "down" takes it away, and nothing of it stays in the system.
//
// The file is the default one. It names no DNS server: one is valid only
// where a route of the file reaches it outside the network of the adapter
// (state.Config.Validate), which outside the capture is a route of its
// own, and the file has none but the network of the adapter. The DNS
// servers are looked at in the second test, under the capture. (The runs
// of 21 December 2026 named a server in the network of the adapter, then
// one in no route, then gave this test the route to everything so that
// one was reached: that file captures, and "up" put the capture and the
// lock on.)
func TestTheAdapterComesUpAndGoesDownAsRoot(t *testing.T) {
	roottest.Asked(t)
	before := resolvers(t)
	e, _ := newRootEngine(t, nil)
	ctx := context.Background()
	if err := e.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	st := e.Status()
	if st.State != api.StateUp || st.Adapter != device.Name || st.Capture || st.Lock {
		t.Fatalf("after up the status is %+v; want up, with the adapter %q, no capture and no lock",
			st, device.Name)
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
	// And nothing else does: no route to everything is on the
	// adapter, as capture is off.
	if n := routesToEverything(t, name); n != 0 {
		t.Errorf("%d routes to everything are on the adapter, and capture is off", n)
	}
	// The address of the machine on the adapter answers, as on Windows,
	// where the kernel loops a packet to it back. On macOS the packet comes
	// out of the adapter, and the filter writes it back (filter.LoopBack):
	// without that nothing answered it (21 December 2026, 13:20).
	roottest.Tool("/sbin/ping", "-c", "1", "-t", "3", "10.10.0.2").Ran(t,
		"a ping of the address of the machine on the adapter")
	// A program of the machine connects to its own address on the adapter
	// (the echo pair of M-Fixing, on one machine), and the connection
	// stays on the machine: the lists are not asked of it, and "conns" has
	// no line of it.
	ln, err := net.Listen("tcp", net.JoinHostPort("10.10.0.2", "0"))
	if err != nil {
		t.Fatalf("listening at the address of the machine on the adapter: %v", err)
	}
	defer ln.Close()
	hello := []byte("hello")
	heard := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			heard <- err
			return
		}
		defer conn.Close()
		got := make([]byte, len(hello))
		if _, err = io.ReadFull(conn, got); err == nil {
			_, err = conn.Write(got)
		}
		heard <- err
	}()
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("connecting to the address of the machine on its adapter: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(hello); err != nil {
		t.Fatalf("sending to the address of the machine on its adapter: %v", err)
	}
	got := make([]byte, len(hello))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, hello) {
		t.Errorf("what came back from the address of the machine on its adapter is %q, %v; want %q",
			got, err, hello)
	}
	if err := <-heard; err != nil {
		t.Errorf("at the address of the machine on its adapter: %v", err)
	}
	for _, c := range e.Conns() {
		if c.Src == "10.10.0.2" && c.Dst == "10.10.0.2" {
			t.Errorf("\"conns\" has a line of the connection of the machine with itself: %+v", c)
		}
	}
	// The adapter has no DNS servers, and the resolvers of the machine are
	// what they were: on macOS the servers of the adapter would be the
	// default resolver of the whole machine.
	resolversAgain(t, before)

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
	resolversAgain(t, before)
}

// TestCaptureAndTheLockGoOnAndOffAsRoot: "capture on" puts the routes to
// everything on the adapter and the network lock on, and the DNS servers
// of the adapter are the first resolvers of the machine. A connection of
// the machine comes to tuntap, and the lists say what becomes of it:
// refused while they name it not, let through to the internet when they
// do. "capture off" takes the routes, the lock and the resolvers off.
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

	before := resolvers(t)
	e, _ := newRootEngine(t, nil)
	ctx := context.Background()
	if err := e.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	name, err := e.device().Name()
	if err != nil || !strings.HasPrefix(name, "utun") {
		t.Fatalf("the adapter is named %q, %v; want a utun", name, err)
	}
	// The way out of tuntap's own sockets, which are bound to the card: a
	// socket of UDP is connected, and nothing is sent.
	bound := netcfg.NewBound(netcfg.TunnelID(e.device()))
	defer bound.Close()
	wayOut := func() (string, error) {
		conn, err := bound.Dial(ctx, "udp4", netip.MustParseAddrPort("1.1.1.1:53"))
		if err != nil {
			return "", err
		}
		defer conn.Close()
		return conn.LocalAddr().(*net.UDPAddr).IP.String(), nil
	}
	card, cardErr := wayOut()
	if err := e.Capture(ctx, true); err != nil {
		t.Fatalf("capture on: %v", err)
	}
	st := e.Status()
	if !st.Capture || len(st.Routes) < 2 {
		t.Errorf("after capture on the status is %+v; want capture, with the routes to everything", st)
	}
	// What goes to an address of the internet comes out of the adapter now.
	if n := routesToEverything(t, name); n != len(everything4) {
		t.Errorf("%d of the routes to everything are on the adapter; want %v", n, everything4)
	}
	for _, address := range []string{"1.1.1.1", "193.0.0.1"} {
		if way := wayTo(t, address); way != name {
			t.Errorf("under capture the way to %s is %q; want %s, the adapter", address, way, name)
		}
	}
	// tuntap itself still has its way out by the card, as before.
	if cardErr != nil {
		t.Logf("the machine has no way to the internet (%v): that tuntap keeps it is not tested", cardErr)
	} else if now, err := wayOut(); err != nil || now != card {
		t.Errorf("under capture a socket of tuntap goes out from %q, %v; want %s, the card", now, err, card)
	}
	what, err := (lock.Locker{}).State()
	if err != nil || !what.On || !what.AsMade {
		t.Errorf("the lock is %+v, %v; want on, as made", what, err)
	}
	roottest.Tool("/sbin/pfctl", "-a", lock.Anchor, "-sr").Has(t, "the rules of the lock", " on "+name+" ")
	// With no DNS server in the file, the capture takes the defaults that
	// the routes reach (Config.Servers); on macOS they are the default
	// resolver of the machine, in the order of the file's defaults.
	saved, err := e.opts.Store.Load()
	if err != nil {
		t.Fatal(err)
	}
	var servers []string
	for _, server := range state.DefaultDNS {
		if saved.Reached(server) {
			servers = append(servers, server.String())
		}
	}
	if len(servers) == 0 {
		t.Fatalf("no default DNS server is reached by the routes %v", saved.Routes)
	}
	words := make([]string, 0, len(servers))
	for i, server := range servers {
		words = append(words, fmt.Sprintf("nameserver[%d] : %s", i, server))
	}
	roottest.Tool("/usr/sbin/scutil", "--dns").Has(t, "the resolvers of the machine under capture", words...)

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
	if n := routesToEverything(t, name); n != 0 {
		t.Errorf("%d routes to everything are still on the adapter after capture off", n)
	}
	if what, err := (lock.Locker{}).State(); err != nil || what.On {
		t.Errorf("the lock is %+v, %v; want off", what, err)
	}
	// The adapter has no DNS servers again, and the resolvers of the
	// machine are what they were.
	resolversAgain(t, before)
	if err := e.Down(ctx); err != nil {
		t.Fatalf("down: %v", err)
	}
	resolversAgain(t, before)
}
