package engine

// The capture of the traffic of the machine (M-Fixing, part 5, section
// 2.4): "capture on" and "capture off" write the routes to everything
// into config.json and apply them, with the network lock, while the
// adapter is up, and write the file alone while it is down.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// captureConfig is a machine that is not captured: the network of the
// adapter alone in "routes", with, and without, an address of IPv6.
func captureConfig(with6 bool) state.Config {
	c := downConfig()
	if with6 {
		c.SecondAddress = netip.MustParseAddr("fd00::2")
	}
	return c
}

// captureRoutes are the routes that "capture on" writes: the routes to
// everything, the network of the adapter, and, when the machine has an
// address of IPv6, its network — the one that is usual for the family,
// fd00::/64, when the file had none of it.
func captureRoutes(with6 bool, cfg state.Config) []netip.Prefix {
	routes := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("10.10.0.0/24"),
	}
	if with6 {
		routes = append(routes, netip.MustParsePrefix("::/0"),
			netip.MustParsePrefix("fd00::/64"))
	}
	slices.SortFunc(routes, func(a, b netip.Prefix) int {
		if a.Addr().Is4() != b.Addr().Is4() {
			if a.Addr().Is4() {
				return -1
			}
			return 1
		}
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return routes
}

// TestCaptureOnAndOffWhileDown: the routes go into config.json, and
// nothing is applied. Twice in a row, with IPv6 and without, and what
// the file holds after each.
func TestCaptureOnAndOffWhileDown(t *testing.T) {
	for _, with6 := range []bool{false, true} {
		te := newTestEngine(t, captureConfig(with6))
		l := &fakeLock{}
		wire(te, l)

		// on, twice in a row: the routes are in the file once, and stay.
		for i := range 2 {
			if err := te.e.Capture(context.Background(), true); err != nil {
				t.Fatalf("capture on (%d): %v", i, err)
			}
			saved, err := te.store.Load()
			if err != nil {
				t.Fatal(err)
			}
			if want := captureRoutes(with6, saved); !slices.Equal(saved.Routes, want) {
				t.Fatalf("capture on (%d): the routes of the file are %v; want %v", i, saved.Routes, want)
			}
			if st := te.e.Status(); !st.Capture {
				t.Errorf("capture on (%d): the status says capture %v; want on", i, st.Capture)
			}
		}
		// Nothing was applied, nothing was locked, and no route of the
		// local networks was made: the adapter is down.
		if applied, _ := te.net.calls(); applied != 0 {
			t.Errorf("capture on while down: the network configuration was applied %d times; want none", applied)
		}
		if len(l.enabled) != 0 {
			t.Errorf("capture on while down: the lock went on %d times; want none", len(l.enabled))
		}
		if starts, _, _ := te.local.calls(); starts != 0 {
			t.Errorf("capture on while down: the routes of the local networks were started %d times; want none", starts)
		}

		// off: the routes to everything go out of the file, the network of
		// the adapter stays.
		if err := te.e.Capture(context.Background(), false); err != nil {
			t.Fatalf("capture off: %v", err)
		}
		saved, err := te.store.Load()
		if err != nil {
			t.Fatal(err)
		}
		want := []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")}
		if with6 {
			want = append(want, netip.MustParsePrefix("fd00::/64"))
		}
		if !slices.Equal(saved.Routes, want) {
			t.Fatalf("capture off: the routes of the file are %v; want %v (the networks of the adapter stay)", saved.Routes, want)
		}
		if st := te.e.Status(); st.Capture {
			t.Error("capture off: the status says capture on; want off")
		}
	}
}

// TestCaptureOnAndOffWhileUp: the lock goes on before the routes, the
// routes of the local networks are started, and both go with capture off,
// whatever the kill switch says.
func TestCaptureOnAndOffWhileUp(t *testing.T) {
	te := newTestEngine(t, captureConfig(false))
	l := &fakeLock{}
	wire(te, l)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The order of the capture on: the lock before the routes, so that
	// nothing goes by the card while the routes are still the old ones.
	var appliedAtLock []int
	l.tellOrder = func(string) {
		applied, _ := te.net.calls()
		appliedAtLock = append(appliedAtLock, applied)
	}

	if err := te.e.Capture(context.Background(), true); err != nil {
		t.Fatalf("capture on: %v", err)
	}
	// Up applied the network once (without the capture); the lock of the
	// capture went on when that one was the only apply there was, and the
	// apply of the capture came after it.
	if len(appliedAtLock) != 1 || appliedAtLock[0] != 1 {
		t.Fatalf("capture on: the lock went on after %v applies of the network; want after the one of up, before the one of the capture", appliedAtLock)
	}
	applied, _ := te.net.calls()
	if applied != 2 {
		t.Fatalf("capture on: the network configuration was applied %d times; want twice, of up and of the capture", applied)
	}
	if got := te.net.applied[1].Routes; !slices.Equal(got, captureRoutes(false, captureConfig(false))) {
		t.Errorf("capture on: the routes applied are %v; want %v", got, captureRoutes(false, captureConfig(false)))
	}
	if !te.net.applied[1].Address.IsValid() {
		t.Error("capture on: the address of the adapter was not applied")
	}
	starts, closes, made := te.local.calls()
	if starts != 1 || closes != 0 || !made {
		t.Fatalf("capture on: the routes of the local networks were started %d times, closed %d, made %v; want once, none, true",
			starts, closes, made)
	}
	if !te.local.all4[0] || te.local.all6[0] {
		t.Errorf("capture on: the local routes were started for IPv4 %v and IPv6 %v; want true, false",
			te.local.all4[0], te.local.all6[0])
	}
	if st := te.e.Status(); !st.Capture || !st.Lock {
		t.Errorf("capture on: the status says capture %v, lock %v; want on, on", st.Capture, st.Lock)
	}
	saved, err := te.store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if want := captureRoutes(false, saved); !slices.Equal(saved.Routes, want) {
		t.Errorf("capture on: the routes of the file are %v; want %v", saved.Routes, want)
	}

	// off, whatever the kill switch says: the routes of the local networks
	// go, the routes of the adapter are set again without the route to
	// everything, and the lock goes off after them.
	te.e.opts.Store.SetKillSwitch(true)
	if err := te.e.Capture(context.Background(), false); err != nil {
		t.Fatalf("capture off: %v", err)
	}
	_, resets := te.net.calls()
	if resets != 0 {
		t.Errorf("capture off: the network configuration was reset %d times; the routes are applied, not reset", resets)
	}
	applied, _ = te.net.calls()
	if applied != 3 {
		t.Fatalf("capture off: the network configuration was applied %d times; want three, of up, of the capture on and of the capture off", applied)
	}
	if got := te.net.applied[2].Routes; !slices.Equal(got,
		[]netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")}) {
		t.Errorf("capture off: the routes applied are %v; want the network of the adapter alone", got)
	}
	if len(te.net.applied[2].DNS) != 0 {
		t.Errorf("capture off: the DNS servers %v were applied; want none outside the capture",
			te.net.applied[2].DNS)
	}
	starts, closes, made = te.local.calls()
	if starts != 1 || closes != 1 || made {
		t.Fatalf("capture off: the routes of the local networks were started %d times, closed %d, made %v; want closed once, not made",
			starts, closes, made)
	}
	if st := te.e.Status(); st.Capture || st.Lock {
		t.Errorf("capture off: the status says capture %v, lock %v; want off, off", st.Capture, st.Lock)
	}

	// on and off again: the second round is as the first.
	if err := te.e.Capture(context.Background(), true); err != nil {
		t.Fatalf("capture on again: %v", err)
	}
	if err := te.e.Capture(context.Background(), false); err != nil {
		t.Fatalf("capture off again: %v", err)
	}
	if st := te.e.Status(); st.Capture || st.Lock {
		t.Errorf("after on and off again: the status says capture %v, lock %v; want off, off",
			st.Capture, st.Lock)
	}
}

// TestCaptureOnWithIPv6: with an address of IPv6 on the adapter, ::/0
// comes with capture on, and the routes of the local networks are made
// for both families.
func TestCaptureOnWithIPv6(t *testing.T) {
	te := newTestEngine(t, captureConfig(true))
	l := &fakeLock{}
	wire(te, l)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Capture(context.Background(), true); err != nil {
		t.Fatalf("capture on: %v", err)
	}
	applied, _ := te.net.calls()
	if applied != 2 {
		t.Fatalf("capture on: the network configuration was applied %d times; want twice, of up and of the capture", applied)
	}
	if got := te.net.applied[1].Routes; !slices.Equal(got, captureRoutes(true, captureConfig(true))) {
		t.Errorf("capture on: the routes applied are %v; want %v", got, captureRoutes(true, captureConfig(true)))
	}
	starts, _, _ := te.local.calls()
	if starts != 1 || !te.local.all4[0] || !te.local.all6[0] {
		t.Fatalf("capture on: the local routes were started %d times for IPv4 %v and IPv6 %v; want once, true, true",
			starts, te.local.all4[0], te.local.all6[0])
	}
	// off: ::/0 goes, and the address of IPv6 keeps its network.
	if err := te.e.Capture(context.Background(), false); err != nil {
		t.Fatalf("capture off: %v", err)
	}
	applied, _ = te.net.calls()
	if applied != 3 {
		t.Fatalf("capture off: the network configuration was applied %d times; want three, of up, of the capture on and of the capture off", applied)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("10.10.0.0/24"),
		netip.MustParsePrefix("fd00::/64"),
	}
	if got := te.net.applied[2].Routes; !slices.Equal(got, want) {
		t.Errorf("capture off: the routes applied are %v; want %v", got, want)
	}
}

// TestCaptureOnWithTheLockRefused: the routes are put back, and the
// machine is not captured. What the file says is what the adapter has.
func TestCaptureOnWithTheLockRefused(t *testing.T) {
	te := newTestEngine(t, captureConfig(false))
	l := &fakeLock{}
	wire(te, l)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	l.err = errNoLock
	l.mu.Unlock()
	if err := te.e.Capture(context.Background(), true); err == nil {
		t.Fatal("capture on with the lock refused went; want an error")
	}
	saved, err := te.store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(saved.Routes, []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")}) {
		t.Errorf("the routes of the file are %v; want what they were", saved.Routes)
	}
	if st := te.e.Status(); st.Capture {
		t.Error("the status says capture on; want off")
	}
	applied, _ := te.net.calls()
	if applied != 1 {
		t.Errorf("the network configuration was applied %d times; want once, of up alone", applied)
	}
}

// TestCaptureOffWithTheRoutesRefused: the routes cannot be applied, and
// config.json is put back: the capture stays on, and the lock with it.
func TestCaptureOffWithTheRoutesRefused(t *testing.T) {
	te := newTestEngine(t, captureConfig(false))
	l := &fakeLock{}
	wire(te, l)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Capture(context.Background(), true); err != nil {
		t.Fatalf("capture on: %v", err)
	}
	te.net.mu.Lock()
	te.net.applyErr = errors.New("Windows says no")
	te.net.mu.Unlock()
	if err := te.e.Capture(context.Background(), false); err == nil {
		t.Fatal("capture off with the routes refused went; want an error")
	}
	te.net.mu.Lock()
	te.net.applyErr = nil
	te.net.mu.Unlock()
	saved, err := te.store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if want := captureRoutes(false, saved); !slices.Equal(saved.Routes, want) {
		t.Errorf("the routes of the file are %v; want the ones of the capture (%v)", saved.Routes, want)
	}
	if st := te.e.Status(); !st.Capture || !st.Lock {
		t.Errorf("the status says capture %v, lock %v; want on, on", st.Capture, st.Lock)
	}
}

// TestCaptureWithTheFileRefused: config.json cannot be read, and the
// capture is not changed.
func TestCaptureWithTheFileRefused(t *testing.T) {
	te := newTestEngine(t, captureConfig(false))
	te.store.mu.Lock()
	te.store.loadErr = errDisk
	te.store.mu.Unlock()
	if err := te.e.Capture(context.Background(), true); err == nil {
		t.Fatal("capture on with a file that cannot be read went; want an error")
	}
	te.store.mu.Lock()
	te.store.loadErr = nil
	te.store.mu.Unlock()
	saved, err := te.store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.Routes) != 1 {
		t.Errorf("the routes of the file are %v; want what they were", saved.Routes)
	}
}

// TestCaptureStartsAndEndsWithTheAdapter: the adapter comes up under
// capture, the routes of the local networks are started, and go when the
// adapter goes down, and when the server stops.
func TestCaptureStartsAndEndsWithTheAdapter(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, _, _ := te.local.calls()
	if starts != 1 {
		t.Fatalf("the adapter is up under capture, and the local routes were started %d times; want once", starts)
	}
	if _, _, made := te.local.calls(); !made {
		t.Fatal("the local routes say they made nothing")
	}
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	starts, closes, made := te.local.calls()
	if starts != 1 || closes != 1 || made {
		t.Fatalf("the adapter is down, and the local routes were started %d times, closed %d, made %v; want closed once, not made",
			starts, closes, made)
	}
}

// TestCaptureThatCannotBeMadeIsSaidAsAWarning: the routes of the local
// networks cannot be made, and the capture stays on: the status says it
// as a warning.
func TestCaptureThatCannotBeMadeIsSaidAsAWarning(t *testing.T) {
	te := newTestEngine(t, fullTunnel(false))
	l := &fakeLock{}
	wire(te, l)
	te.local.mu.Lock()
	te.local.startErr = errors.New("Windows says no")
	te.local.mu.Unlock()
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := te.e.Status()
	if !st.Capture {
		t.Error("the status says capture off; the capture stays on when the local routes cannot be made")
	}
	if st.Warning == "" {
		t.Fatal("the status says no warning; want the local routes that cannot be made")
	}
	for _, want := range []string{"local network", "capture stays on"} {
		if !containsString(st.Warning, want) {
			t.Errorf("the warning does not say %q: %s", want, st.Warning)
		}
	}
	_, _, made := te.local.calls()
	if made {
		t.Error("the local routes say they made the routes; want nothing made")
	}
	// The adapter goes down, and the warning goes with what went away.
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := te.e.Status(); st.Warning != "" {
		t.Errorf("the adapter is down, and the status says the warning %q; want none", st.Warning)
	}
}

func containsString(said, want string) bool {
	return len(said) >= len(want) && (func() bool {
		for i := 0; i+len(want) <= len(said); i++ {
			if said[i:i+len(want)] == want {
				return true
			}
		}
		return false
	})()
}

// TestCaptureOfAConfigThatTheUpBrings: an installation that is captured
// in config.json ("up": true) comes up captured at the start of the
// server, with the local routes started once.
func TestCaptureOfAConfigThatTheUpBrings(t *testing.T) {
	cfg := fullTunnel(false)
	cfg.Up = true
	te := newTestEngine(t, cfg)
	l := &fakeLock{}
	wire(te, l)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() { done <- te.e.Run(ctx, ln) }()
	waitFor(t, "the adapter is up under capture", func() bool {
		st := te.e.Status()
		return st.Capture && st.State == api.StateUp
	})
	starts, _, _ := te.local.calls()
	if starts != 1 {
		t.Fatalf("the server started under capture, and the local routes were started %d times; want once", starts)
	}
	st := te.e.Status()
	if !st.Capture || st.State != api.StateUp {
		t.Fatalf("the status says capture %v, state %q; want on, up", st.Capture, st.State)
	}
	cancel()
	<-done
	_, closes, _ := te.local.calls()
	if closes != 1 {
		t.Errorf("the server stopped, and the local routes were closed %d times; want once", closes)
	}
}

// TestStatusAndCXListSaysWhoDecidesAndItsPorts: "status" says which
// instance decides, and "cx list" says of the instance that it decides
// and which ports it has open, a list also when it is empty (M-Fixing,
// part 5, section 6). The rig is that of part 4: a real CX manager with
// programs of the test, and the ports of one instance opened through its
// own words of control.
func TestStatusAndCXListSaysWhoDecidesAndItsPorts(t *testing.T) {
	tcpOwn, _, closeTCP := startEchoTCP(t, "tcp4", "127.0.0.1:0", "decider-port")
	defer closeTCP()

	sys := newScriptedSystem(t)
	sys.onStart = func(name string, tree *scriptedTree) {
		if name != "p1" {
			return
		}
		tree.onListen = func(proto string, port uint16) (bool, error) {
			return proto == "tcp" && port == tcpOwn, nil
		}
		tree.onTCPPeer = func(ownPort, _ uint16) (bool, error) {
			return ownPort == tcpOwn, nil
		}
	}
	cfg := downConfig()
	cfg.CX.Instances = []state.CXInstance{
		cxInstance("dec", "part4.cx", func(i *state.CXInstance) {
			i.Control = []string{cxmgr.ControlDecide}
			i.Autostart = true
		}),
		cxInstance("p1", "part4.cx", func(i *state.CXInstance) {
			i.Control = []string{cxmgr.ControlPorts}
			i.Autostart = true
		}),
	}
	te, stop := part4Engine(t, cfg, sys)
	defer stop()
	waitFor(t, "both instances running", func() bool {
		return sys.latest("dec") != nil && sys.latest("p1") != nil
	})

	// The open port of p1, through its own words of control (section 5.3).
	sys.latest("p1").say(fmt.Sprintf("@tuntap port open tcp 8080 %d", tcpOwn))
	waitFor(t, "p1 port opened", func() bool { return hasOpenPort(te, forward.ProtoTCP, 8080, "p1") })

	list := te.e.CXList()
	if len(list) != 2 {
		t.Fatalf("cx list has %d instances; want two", len(list))
	}
	byName := map[string]api.CXStatus{}
	for _, st := range list {
		byName[st.Name] = st
	}
	dec := byName["dec"]
	if !dec.Decides {
		t.Error("cx list says the instance that decides does not decide")
	}
	if dec.Ports == nil || len(dec.Ports) != 0 {
		t.Errorf("cx list says the ports of the decider are %v; want an empty list", dec.Ports)
	}
	p1 := byName["p1"]
	if p1.Decides {
		t.Error("cx list says the instance with the ports decides; want no")
	}
	want := []string{fmt.Sprintf("tcp:8080->%d", tcpOwn)}
	if !slices.Equal(p1.Ports, want) {
		t.Errorf("cx list says the ports of p1 are %v; want %v", p1.Ports, want)
	}
	if st := te.e.Status(); st.Decider != "dec" {
		t.Errorf("status says the instance that decides is %q; want dec", st.Decider)
	}

	// The decider stops: it decides no more, and the status says nobody.
	if _, err := te.e.CXStop("dec"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the decider is stopped", func() bool {
		return te.e.Status().Decider == ""
	})
	if st := te.e.Status(); st.Decider != "" {
		t.Errorf("status says the instance that decides is %q; want nobody", st.Decider)
	}
	for _, st := range te.e.CXList() {
		if st.Name == "dec" && st.Decides {
			t.Error("cx list says the stopped instance decides; want no")
		}
	}
	// The ports went with the end of the process of p1.
	if _, err := te.e.CXStop("p1"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "p1 stopped", func() bool {
		for _, st := range te.e.CXList() {
			if st.Name == "p1" {
				return len(st.Ports) == 0
			}
		}
		return false
	})
}

// hasOpenPort is what the tests of part 4 look for: a port of the
// instance in the engine.
func hasOpenPort(te *testEngine, proto uint8, port uint16, inst string) bool {
	te.e.portsMu.Lock()
	defer te.e.portsMu.Unlock()
	e, ok := te.e.ports[portKey{proto: proto, port: port}]
	return ok && e.instance == inst
}

// TestCaptureOnWithAnAdapterOfIPv6Alone: an adapter that has an address
// of IPv6 and none of IPv4 is captured with ::/0 alone, and the routes
// to everything of IPv4 are not written, for a route of a family needs
// an address of that family (R-Fixing-18).
func TestCaptureOnWithAnAdapterOfIPv6Alone(t *testing.T) {
	cfg := captureConfig(true)
	cfg.Address = netip.MustParseAddr("fd00::2")
	cfg.SecondAddress = netip.Addr{}
	cfg.Routes = []netip.Prefix{netip.MustParsePrefix("fd00::/64")}
	te := newTestEngine(t, cfg)
	l := &fakeLock{}
	wire(te, l)

	// on, while the adapter is down: the file says ::/0 and the network
	// of the adapter, and no route of IPv4.
	if err := te.e.Capture(context.Background(), true); err != nil {
		t.Fatalf("capture on: %v", err)
	}
	saved, err := te.store.Load()
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("::/0"),
		netip.MustParsePrefix("fd00::/64"),
	}
	if !slices.Equal(saved.Routes, want) {
		t.Fatalf("the routes of the file are %v; want %v", saved.Routes, want)
	}
	if st := te.e.Status(); !st.Capture {
		t.Error("the status says capture off; want on")
	}
	// off: the routes to everything of the one family go, and the
	// networks of the adapter stay.
	if err := te.e.Capture(context.Background(), false); err != nil {
		t.Fatalf("capture off: %v", err)
	}
	saved, err = te.store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(saved.Routes, []netip.Prefix{netip.MustParsePrefix("fd00::/64")}) {
		t.Fatalf("the routes of the file are %v; want the network of the adapter", saved.Routes)
	}
}

// adapterOfTest is the routes of the adapter as the system has them: a
// change puts them on before it fails, for what failed came after them (the
// address, the metric or the DNS servers). fails is what the next changes
// give, one after another; after them every change holds. As the one of
// Windows, a change does nothing when its context ended.
type adapterOfTest struct {
	mu      sync.Mutex
	routes  []netip.Prefix
	fails   []error
	applies int
	// during is asked while a change is made, with its number from 1.
	during func(n int)
	// limited says of each change whether its context has a time limit.
	limited []bool
}

func (a *adapterOfTest) Apply(ctx context.Context, _ tun.Device, cfg netcfg.Config) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.applies++
	_, limit := ctx.Deadline()
	a.limited = append(a.limited, limit)
	if err := ctx.Err(); err != nil {
		return err
	}
	if a.during != nil {
		a.during(a.applies)
	}
	var err error
	if len(a.fails) > 0 {
		err, a.fails = a.fails[0], a.fails[1:]
	}
	a.routes = slices.Clone(cfg.Routes)
	return err
}

func (a *adapterOfTest) Reset(tun.Device, netcfg.Config) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.routes = nil
	return nil
}

func (a *adapterOfTest) Gone(tun.Device) error { return nil }

// failing makes the next changes give errs.
func (a *adapterOfTest) failing(errs ...error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.fails = errs
}

func (a *adapterOfTest) has() []netip.Prefix {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.routes)
}

// captureRig is an engine with the adapter up, not captured, with an
// address of IPv6 that has no route, over an adapterOfTest.
func captureRig(t *testing.T) (*testEngine, *adapterOfTest, *fakeLock) {
	t.Helper()
	te := newTestEngine(t, captureConfig(true))
	l := &fakeLock{}
	wire(te, l)
	on := &adapterOfTest{}
	te.e.opts.Network = on
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	return te, on, l
}

var errRoutes = errors.New("the system says no")

// checkCapture checks what is on the adapter, what the file says, and what
// "status" says of the capture and of the lock.
func checkCapture(t *testing.T, te *testEngine, on *adapterOfTest,
	routes, file []netip.Prefix, capture, locked bool) {
	t.Helper()
	if got := on.has(); !slices.Equal(got, routes) {
		t.Errorf("the routes of the adapter are %v; want %v", got, routes)
	}
	saved, err := te.store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(saved.Routes, file) {
		t.Errorf("the routes of the file are %v; want %v", saved.Routes, file)
	}
	if st := te.e.Status(); st.Capture != capture || st.Lock != locked {
		t.Errorf("the status says capture %v, lock %v; want %v, %v", st.Capture, st.Lock, capture, locked)
	}
}

var adapterAlone = []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")}

// TestCaptureOnThatFailsPutsTheLockOff: the routes could not be applied, and
// what the adapter had is put back on it. The lock that went on first goes
// off again, whatever the kill switch says of an up that failed: the machine
// is not left locked while status says the capture is off (R-Fixing-08).
func TestCaptureOnThatFailsPutsTheLockOff(t *testing.T) {
	te, on, l := captureRig(t)
	on.failing(errRoutes)
	if err := te.e.Capture(context.Background(), true); !errors.Is(err, errRoutes) {
		t.Fatalf("capture on with the routes refused gave %v; want why", err)
	}
	checkCapture(t, te, on, adapterAlone, adapterAlone, false, false)
	if got := l.off(); got != 1 {
		t.Errorf("the lock was taken off %d times; want once", got)
	}
	if starts, _, _ := te.local.calls(); starts != 0 {
		t.Errorf("the routes of the local networks were started %d times; want none", starts)
	}
}

// TestCaptureOnWithALockThatIsNotAsAskedPutsItOff: the lock went on, and not
// as it was asked for, so the capture does not go on. The lock that is on goes
// off again (R-Fixing-08).
func TestCaptureOnWithALockThatIsNotAsAskedPutsItOff(t *testing.T) {
	te, on, l := captureRig(t)
	l.mu.Lock()
	l.behind = errNoLock
	l.mu.Unlock()
	if err := te.e.Capture(context.Background(), true); !errors.Is(err, errLock) {
		t.Fatalf("capture on gave %v; want what is wrong with the lock", err)
	}
	checkCapture(t, te, on, adapterAlone, adapterAlone, false, false)
	if got := l.off(); got != 1 {
		t.Errorf("the lock was taken off %d times; want once", got)
	}
}

// TestCaptureOnThatCannotBePutBackKeepsTheLock: the routes could not be
// applied, and could not be put back either. A part of the capture may be on
// the adapter, so the lock stays on, and the error says what takes both off.
// "capture off" does (R-Fixing-08).
func TestCaptureOnThatCannotBePutBackKeepsTheLock(t *testing.T) {
	te, on, l := captureRig(t)
	on.failing(errRoutes, errRoutes)
	err := te.e.Capture(context.Background(), true)
	if !errors.Is(err, errRoutes) || !strings.Contains(err.Error(), "the network lock stays on") ||
		!strings.Contains(err.Error(), "capture off") {
		t.Fatalf("capture on gave %v; want that the lock stays on, and what takes it off", err)
	}
	// What is on the adapter is what the second change left there.
	checkCapture(t, te, on, adapterAlone, adapterAlone, false, true)
	if got := l.off(); got != 0 {
		t.Errorf("the lock was taken off %d times; want none", got)
	}
	if err := te.e.Capture(context.Background(), false); err != nil {
		t.Fatalf("capture off after that: %v", err)
	}
	checkCapture(t, te, on, captureOffRoutes, captureOffRoutes, false, false)
}

// captureOffRoutes is what "capture off" writes for captureConfig(true): the
// network of each address of the adapter.
var captureOffRoutes = []netip.Prefix{
	netip.MustParsePrefix("10.10.0.0/24"),
	netip.MustParsePrefix("fd00::/64"),
}

// TestCaptureOffThatFailsStaysCaptured: the routes could not be taken off,
// and the capture stays as it was, with the lock: what the adapter had is
// put back, and the routes of the local networks are watched again. So it is
// when the way back failed too, and when the file could not be written
// (R-Fixing-08).
func TestCaptureOffThatFailsStaysCaptured(t *testing.T) {
	captured := captureRoutes(true, state.Config{})
	for _, tc := range []struct {
		name  string
		fails []error
		disk  error // the file cannot be put back
		file  []netip.Prefix
		says  string
	}{
		{"the way back holds", []error{errRoutes}, nil, captured, "taking the routes to everything off"},
		{"the way back fails too", []error{errRoutes, errRoutes}, nil, captured, "the network lock stays on"},
		{"the file cannot be put back", []error{errRoutes}, errDisk, captureOffRoutes, "config.json could not be put back"},
		{"neither can be put back", []error{errRoutes, errRoutes}, errDisk, captureOffRoutes, "the network lock stays on"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			te, on, l := captureRig(t)
			if err := te.e.Capture(context.Background(), true); err != nil {
				t.Fatalf("capture on: %v", err)
			}
			on.failing(tc.fails...)
			if tc.disk != nil {
				// The file was written once, for "off", when the first
				// change is made, and cannot be from then on.
				on.during = func(int) {
					te.store.mu.Lock()
					te.store.setErr = tc.disk
					te.store.mu.Unlock()
				}
			}
			err := te.e.Capture(context.Background(), false)
			if !errors.Is(err, errRoutes) || !strings.Contains(err.Error(), tc.says) {
				t.Fatalf("capture off gave %v; want %q in it", err, tc.says)
			}
			checkCapture(t, te, on, captured, tc.file, true, true)
			if got := l.off(); got != 0 {
				t.Errorf("the lock was taken off %d times; want none", got)
			}
			if starts, closes, made := te.local.calls(); starts != 2 || closes != 1 || !made {
				t.Errorf("the routes of the local networks were started %d times, closed %d, made %v; "+
					"want started again", starts, closes, made)
			}

			// The next one goes, and leaves nothing.
			on.mu.Lock()
			on.during = nil
			on.mu.Unlock()
			te.store.mu.Lock()
			te.store.setErr = nil
			te.store.mu.Unlock()
			if err := te.e.Capture(context.Background(), false); err != nil {
				t.Fatalf("capture off again: %v", err)
			}
			checkCapture(t, te, on, captureOffRoutes, captureOffRoutes, false, false)
		})
	}
}

// TestTheWayBackDoesNotEndWithTheRequest: the request ended while the
// routes were set, which is why that failed. What the adapter had is put
// back all the same, in a time of its own (R-Fixing-08).
func TestTheWayBackDoesNotEndWithTheRequest(t *testing.T) {
	for _, on := range []bool{true, false} {
		t.Run("capture "+onOrOff(on), func(t *testing.T) {
			te, adapter, _ := captureRig(t)
			routes, locked := adapterAlone, false
			if !on {
				if err := te.e.Capture(context.Background(), true); err != nil {
					t.Fatalf("capture on: %v", err)
				}
				routes, locked = captureRoutes(true, state.Config{}), true
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			adapter.mu.Lock()
			first := adapter.applies + 1
			adapter.during = func(n int) {
				if n == first {
					cancel()
				}
			}
			adapter.mu.Unlock()
			adapter.failing(errRoutes)
			if err := te.e.Capture(ctx, on); !errors.Is(err, errRoutes) {
				t.Fatalf("it gave %v; want why", err)
			}
			checkCapture(t, te, adapter, routes, routes, locked, locked)
			if len(adapter.limited) != first+1 || !adapter.limited[first] {
				t.Errorf("the changes had a time limit of their own: %v; want one for the way back",
					adapter.limited)
			}
		})
	}
}

// TestWhatTheWatcherLeftGoesToTheNextOne: a route of a local network that
// could not be taken off is given to what keeps them next, and forgotten
// once the routes of the adapter were set anew or the adapter is gone
// (R-Fixing-14).
func TestWhatTheWatcherLeftGoesToTheNextOne(t *testing.T) {
	left := []netip.Prefix{netip.MustParsePrefix("192.168.71.0/24")}
	te, on, _ := captureRig(t)
	if err := te.e.Capture(context.Background(), true); err != nil {
		t.Fatalf("capture on: %v", err)
	}
	te.local.mu.Lock()
	te.local.leaves = left
	te.local.mu.Unlock()
	on.failing(errRoutes, errRoutes)
	if err := te.e.Capture(context.Background(), false); err == nil {
		t.Fatal("capture off with the routes refused went; want an error")
	}
	// This one goes, and sets the routes of the adapter anew.
	if err := te.e.Capture(context.Background(), false); err != nil {
		t.Fatalf("capture off: %v", err)
	}
	if err := te.e.Capture(context.Background(), true); err != nil {
		t.Fatalf("capture on again: %v", err)
	}
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Capture(context.Background(), true); err != nil {
		t.Fatalf("capture on while down: %v", err)
	}
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	te.local.mu.Lock()
	defer te.local.mu.Unlock()
	want := [][]netip.Prefix{nil, left, nil, nil}
	if !slices.EqualFunc(te.local.given, want, slices.Equal[[]netip.Prefix]) {
		t.Errorf("the ones that keep the routes were given %v; want %v", te.local.given, want)
	}
}

// TestCaptureOffWithTheLockStuckSaysSo: the routes are off, and the lock
// could not be taken off — the command says so, and status says what the
// firewall has (R-Fixing-08).
func TestCaptureOffWithTheLockStuckSaysSo(t *testing.T) {
	te := newTestEngine(t, captureConfig(false))
	l := &fakeLock{}
	wire(te, l)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Capture(context.Background(), true); err != nil {
		t.Fatalf("capture on: %v", err)
	}
	l.mu.Lock()
	l.offErr = errNoLock
	l.mu.Unlock()
	err := te.e.Capture(context.Background(), false)
	if err == nil {
		t.Fatal("capture off with a lock that cannot be taken off went; want an error")
	}
	if !strings.Contains(err.Error(), "network lock") {
		t.Errorf("the error does not say what went wrong with the lock: %v", err)
	}
	l.mu.Lock()
	l.offErr = nil
	l.mu.Unlock()
	// The routes are off, and what the lock left is said until it is
	// taken off.
	st := te.e.Status()
	if st.Capture {
		t.Error("the status says capture on; the routes are off")
	}
	if st.LockError == "" {
		t.Error("the status says nothing of the lock that is on")
	}
	// The lock that is on is said until it is taken off: the engine puts
	// it on again while it believes it should be on (watchLock), and
	// "tuntap kill-switch off" or the next successful capture change
	// takes it off for good.
}

// TestADNSServerOfTheFileKeepsItsWay: a DNS server that only the route to
// everything reached gets a route of its own at "capture off", for else the
// file would be refused and the capture could not go off. "capture on" takes
// it out again. The adapter keeps the servers of the file.
func TestADNSServerOfTheFileKeepsItsWay(t *testing.T) {
	prefixes := func(all ...string) (out []netip.Prefix) {
		for _, p := range all {
			out = append(out, netip.MustParsePrefix(p))
		}
		return out
	}
	captured := prefixes("0.0.0.0/0", "10.10.0.0/24", "10.20.0.0/16", "::/0", "fd00::/64")
	alone := prefixes("9.9.9.9/32", "10.10.0.0/24", "10.20.0.0/16", "2620:fe::fe/128", "fd00::/64")
	for _, up := range []bool{false, true} {
		cfg := captureConfig(true)
		cfg.Routes = captured
		cfg.DNS = []netip.Addr{netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("2620:fe::fe")}
		te := newTestEngine(t, cfg)
		wire(te, &fakeLock{})
		if up {
			if err := te.e.Up(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		for range 2 {
			for _, on := range []bool{false, true} {
				if err := te.e.Capture(context.Background(), on); err != nil {
					t.Fatalf("up %v: capture %v: %v", up, on, err)
				}
				saved, err := te.store.Load()
				if err != nil {
					t.Fatalf("up %v: the file after capture %v: %v", up, on, err)
				}
				want := alone
				if on {
					want = captured
				}
				if !slices.Equal(saved.Routes, want) {
					t.Errorf("up %v: after capture %v the routes are %v; want %v", up, on, saved.Routes, want)
				}
				if !on && len(saved.RoutedDNS()) != 2 {
					t.Errorf("up %v: the servers with a route of their own are %v; want both", up, saved.RoutedDNS())
				}
				// What goes to a DNS server is sent on by the stack.
				if nets := saved.AdapterNetworks(); slices.ContainsFunc(nets, netip.Prefix.IsSingleIP) {
					t.Errorf("up %v: the route of a DNS server is taken for a network of the adapter: %v", up, nets)
				}
				if up {
					last := te.net.applied[len(te.net.applied)-1]
					if !slices.Equal(last.Routes, want) || !slices.Equal(last.DNS, cfg.DNS) {
						t.Errorf("after capture %v the adapter has the routes %v and the DNS servers %v; want %v and %v",
							on, last.Routes, last.DNS, want, cfg.DNS)
					}
				}
			}
		}
	}
}
