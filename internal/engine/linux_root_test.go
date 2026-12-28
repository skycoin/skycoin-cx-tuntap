//go:build linux && !android

package engine

import (
	"context"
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
	"github.com/skycoin/skycoin-cx-tuntap/internal/roottest"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// What only root can do, for real, in a network of the test's own
// (roottest.InOwnNetwork): the whole program behind the socket, with the
// adapter, the filter, the stack, the routes, the DNS servers and the lock,
// and an internet that answers.

// newRootEngine is an engine with everything real. Its state folder is made
// as the server makes it.
func newRootEngine(t *testing.T, change func(*state.Config)) *Engine {
	t.Helper()
	store, err := state.Open(state.DefaultDir())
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
	logs := &syncBuffer{}
	e, err := New(Options{Store: store, Logger: log.New(logs, "", 0)})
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
	return e
}

func ip(args string) roottest.Says {
	return roottest.Tool("/usr/sbin/ip", strings.Fields(args)...)
}

// wayTo is the interface by which the machine sends to address.
func wayTo(t *testing.T, address string) string {
	t.Helper()
	said := ip("route get " + address)
	said.Ran(t, "the way to "+address)
	_, rest, _ := strings.Cut(said.Out, " dev ")
	name, _, _ := strings.Cut(rest, " ")
	return name
}

// both gives a config an address of IPv6 too.
func both(cfg *state.Config) {
	cfg.SecondAddress = netip.MustParseAddr("fd00:10::2")
	cfg.Routes = append(cfg.Routes, netip.MustParsePrefix("fd00:10::/64"))
}

// TestTheAdapterComesUpAndGoesDownAsRoot: "up" makes the adapter with its
// address, its MTU and the route of its network, and changes nothing else;
// "down" takes it away, and nothing of it stays.
func TestTheAdapterComesUpAndGoesDownAsRoot(t *testing.T) {
	if !roottest.InOwnNetwork(t) {
		return
	}
	roottest.NewInternet(t)
	names := roottest.OfFile("/etc/resolv.conf")
	routes, rules := ip("route show table all").Out, ip("rule show").Out
	e := newRootEngine(t, nil)
	ctx := context.Background()
	if err := e.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if st := e.Status(); st.State != api.StateUp || st.Adapter != device.Name || st.Capture || st.Lock || st.Warning != "" {
		t.Fatalf("after up the status is %+v; want up, with no capture, no lock and no warning", st)
	}
	ip("addr show dev tuntap").Has(t, "the adapter", "UP", "inet 10.10.0.2/32", "mtu 1420")
	for address, want := range map[string]string{"10.10.0.5": "tuntap", "10.10.0.200": "tuntap",
		roottest.Far.String(): roottest.Card, roottest.Gateway.String(): roottest.Card} {
		if way := wayTo(t, address); way != want {
			t.Errorf("the way to %s is %s; want %s", address, way, want)
		}
	}
	// The kernel loops what is for the address of the adapter back itself
	// (filter, kernelLoopsBack), and "conns" has no line of it.
	roottest.Tool("/usr/bin/ping", "-c1", "-W1", "10.10.0.2").Ran(t, "a ping of the address of the adapter")
	ln, err := net.Listen("tcp", "10.10.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if c, err := roottest.Plain("tcp", ln.Addr().String()); err != nil {
		t.Errorf("the machine does not reach its own address on the adapter: %v", err)
	} else {
		_ = c.Close()
	}
	if conns := e.Conns(); len(conns) != 0 {
		t.Errorf("\"conns\" has %+v; want nothing of the machine with itself", conns)
	}
	// Nothing of the internet goes through the program.
	if got, err := roottest.AskTCP(roottest.Far, roottest.Plain); err != nil || got != roottest.CardAddress {
		t.Errorf("with the adapter up a connection comes from %v, %v", got, err)
	}
	if err := e.Down(ctx); err != nil {
		t.Fatalf("down: %v", err)
	}
	if said := ip("link show dev tuntap"); said.Err == nil {
		t.Errorf("the adapter is still there after down: %s", said.Out)
	}
	if now := ip("route show table all").Out; now != routes {
		t.Errorf("after down the routes are\n%s\nand were\n%s", now, routes)
	}
	if now := ip("rule show").Out; now != rules {
		t.Errorf("after down the rules are\n%s\nand were\n%s", now, rules)
	}
	if now := roottest.OfFile("/etc/resolv.conf"); now.Out != names.Out {
		t.Errorf("/etc/resolv.conf is %q; it was %q", now.Out, names.Out)
	}
}

// TestCaptureAsRoot: under capture everything of the machine comes to
// tuntap, the lists say what becomes of it, and what they let through goes
// on by the card, by both families, by TCP, UDP and ping.
func TestCaptureAsRoot(t *testing.T) {
	if !roottest.InOwnNetwork(t) {
		return
	}
	in := roottest.NewInternet(t)
	// The machine asks a server of its own network for names.
	const names = "nameserver 192.0.2.1\n"
	if err := os.Remove("/etc/resolv.conf"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/etc/resolv.conf", []byte(names), 0o644); err != nil {
		t.Fatal(err)
	}
	e := newRootEngine(t, both)
	ctx := context.Background()
	if err := e.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}
	if err := e.Capture(ctx, true); err != nil {
		t.Fatalf("capture on: %v", err)
	}
	if st := e.Status(); !st.Capture || !st.Lock || st.Warning != "" || st.LockError != "" {
		t.Errorf("under capture the status is %+v; want capture and the lock, and nothing wrong", st)
	}
	roottest.OfFile("/etc/resolv.conf").Has(t, "the DNS servers under capture", "nameserver 1.1.1.1\n")
	in.Forget()

	// Nothing is allowed: all is refused, and at once, and nothing leaves.
	machines := []netip.Addr{roottest.Far, roottest.Far6, roottest.Gateway}
	for _, to := range machines {
		began := time.Now()
		if _, err := roottest.AskTCP(to, roottest.Plain); !roottest.Refused(err) || time.Since(began) > time.Second {
			t.Errorf("with nothing allowed a connection to %s got %v after %v; want that it is refused at once",
				to, err, time.Since(began))
		}
		if err := roottest.AskUDP(netip.AddrPortFrom(to, roottest.UDPPort), roottest.Plain); err == nil {
			t.Errorf("with nothing allowed a datagram to %s was answered", to)
		}
	}
	if said := roottest.Tool("/usr/bin/ping", "-c1", "-W1", roottest.Far.String()); said.Err == nil {
		t.Errorf("with nothing allowed a ping was answered: %s", said.Out)
	}
	if seen := in.Seen(); len(seen) != 0 {
		t.Errorf("with nothing allowed these left the machine: %q", seen)
	}
	if !slices.ContainsFunc(e.Conns(), func(c api.Conn) bool {
		return c.Dst == roottest.Far.String() && c.Verdict == api.VerdictDeny
	}) {
		t.Errorf("\"conns\" does not show the connection that was refused: %+v", e.Conns())
	}

	// Allowed, all of it is answered, and goes out from the address of the
	// card.
	for _, rule := range []string{"0.0.0.0/0", "::/0"} {
		if err := e.AddRule(ctx, api.ListAllow, rule); err != nil {
			t.Fatal(err)
		}
	}
	all := func(from4 netip.Addr) {
		t.Helper()
		for to, from := range map[netip.Addr]netip.Addr{roottest.Far: from4, roottest.Far6: roottest.CardAddress6} {
			if to.Is6() && from4 != roottest.CardAddress {
				continue // the second network has IPv4 alone
			}
			if got, err := roottest.AskTCP(to, roottest.Plain); err != nil || got != from {
				t.Errorf("allowed, a connection to %s comes from %v, %v; want from %s", to, got, err, from)
			}
			if err := roottest.AskUDP(netip.AddrPortFrom(to, roottest.UDPPort), roottest.Plain); err != nil {
				t.Errorf("allowed, a datagram to %s: %v", to, err)
			}
		}
		roottest.Tool("/usr/bin/ping", "-c1", "-W2", roottest.Far.String()).Ran(t, "allowed, a ping")
	}
	all(roottest.CardAddress)
	// The network the machine is in is decided and reached the same way.
	if got, err := roottest.AskTCP(roottest.Gateway, roottest.Plain); err != nil || got != roottest.CardAddress {
		t.Errorf("allowed, a connection in the network of the card comes from %v, %v", got, err)
	}
	// One address of it on the deny list: its packets are dropped, and nothing
	// answers them.
	in.Forget()
	if err := e.AddRule(ctx, api.ListDeny, roottest.Far.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := roottest.AskTCP(roottest.Far, roottest.Plain); err == nil || roottest.Refused(err) {
		t.Errorf("denied, a connection got %v; want no answer", err)
	}
	if seen := in.Seen(); len(seen) != 0 {
		t.Errorf("denied, these left the machine: %q", seen)
	}
	if err := e.RemoveRule(ctx, api.ListDeny, roottest.Far.String()); err != nil {
		t.Fatal(err)
	}

	// The machine goes to another network, and the rule is taken away by
	// another program: both are followed.
	in.Move(t)
	all(roottest.CardAddress2)
	ip("rule del priority 5000").Ran(t, "taking the rule away")
	for deadline := time.Now().Add(5 * time.Second); wayTo(t, roottest.Far.String()) != "tuntap"; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the capture did not come back after the rule was taken away")
		}
	}
	all(roottest.CardAddress2)
	if st := e.Status(); st.Warning != "" {
		t.Errorf("the status warns: %s", st.Warning)
	}

	if err := e.Capture(ctx, false); err != nil {
		t.Fatalf("capture off: %v", err)
	}
	if st := e.Status(); st.Capture || st.Lock || st.State != api.StateUp {
		t.Errorf("after capture off the status is %+v; want up, with neither", st)
	}
	if way := wayTo(t, roottest.Far.String()); way != roottest.Card {
		t.Errorf("after capture off the way out is %s", way)
	}
	if what, err := (lock.Locker{}).State(); err != nil || what.On {
		t.Errorf("after capture off the lock is %+v, %v", what, err)
	}
	if now := roottest.OfFile("/etc/resolv.conf"); now.Out != names {
		t.Errorf("after capture off /etc/resolv.conf is %q; want %q", now.Out, names)
	}
}

// TestTheKillSwitchHoldsAsRoot: with it on, an adapter that goes away by
// itself leaves the lock, and a server that starts again takes the machine
// back; "down" opens it.
func TestTheKillSwitchHoldsAsRoot(t *testing.T) {
	if !roottest.InOwnNetwork(t) {
		return
	}
	in := roottest.NewInternet(t)
	e := newRootEngine(t, func(cfg *state.Config) {
		cfg.Filter.Allow = []state.Rule{{Net: netip.MustParsePrefix("0.0.0.0/0")}}
	})
	ctx := context.Background()
	if err := e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.Capture(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := e.SetKillSwitch(ctx, true); err != nil {
		t.Fatalf("kill-switch on: %v", err)
	}
	if got, err := roottest.AskTCP(roottest.Far, roottest.Plain); err != nil || got != roottest.CardAddress {
		t.Fatalf("under capture with the kill switch: from %v, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(state.DefaultDir(), "lock.nft")); err != nil {
		t.Errorf("the rules for the start of the machine: %v", err)
	}
	// The server stops: the adapter goes, and the lock stays.
	e.stopAdapter()
	in.Forget()
	if _, err := roottest.AskTCP(roottest.Far, roottest.Plain); !roottest.Refused(err) {
		t.Errorf("without a server, with the kill switch, a connection got %v; want that it is refused", err)
	}
	if seen := in.Seen(); len(seen) != 0 {
		t.Errorf("without a server, with the kill switch, these left the machine: %q", seen)
	}
	// It starts again, and "down" opens the machine.
	if err := e.Up(ctx); err != nil {
		t.Fatalf("up again: %v", err)
	}
	if got, err := roottest.AskTCP(roottest.Far, roottest.Plain); err != nil || got != roottest.CardAddress {
		t.Errorf("up again: from %v, %v", got, err)
	}
	if err := e.Down(ctx); err != nil {
		t.Fatalf("down: %v", err)
	}
	if what, err := (lock.Locker{}).State(); err != nil || what.On {
		t.Errorf("after down the lock is %+v, %v", what, err)
	}
	if got, err := roottest.AskTCP(roottest.Far, roottest.Plain); err != nil || got != roottest.CardAddress {
		t.Errorf("after down a connection comes from %v, %v", got, err)
	}
}

// TestAsMuchAsTheCardAsRoot moves much through the program, both ways, so
// that the packets come in large pieces, and says how fast it was.
func TestAsMuchAsTheCardAsRoot(t *testing.T) {
	if !roottest.InOwnNetwork(t) {
		return
	}
	roottest.NewInternet(t)
	e := newRootEngine(t, func(cfg *state.Config) {
		cfg.Filter.Allow = []state.Rule{{Net: netip.MustParsePrefix("0.0.0.0/0")}}
	})
	ctx := context.Background()
	if err := e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.Capture(ctx, true); err != nil {
		t.Fatal(err)
	}
	c, err := roottest.Plain("tcp", netip.AddrPortFrom(roottest.Far, roottest.TCPPort).String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const much = 128 << 20
	_ = c.SetDeadline(time.Now().Add(20 * time.Second)) // the copies say it
	began := time.Now()
	go func() {
		piece := make([]byte, 1<<16)
		for sent := 0; sent < much; sent += len(piece) {
			if _, err := c.Write(piece); err != nil {
				return
			}
		}
	}()
	if n, err := io.CopyN(io.Discard, c, much); err != nil {
		t.Fatalf("after %d bytes: %v", n, err)
	}
	took := time.Since(began)
	t.Logf("%d MB out and back in %v: %.0f Mbit/s each way", much>>20, took.Round(time.Millisecond),
		float64(much)*8/1e6/took.Seconds())
}
