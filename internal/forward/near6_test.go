package forward

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A hub on a line that has IPv6 in its own network only, and no way to the
// IPv6 internet (found on the pair on 2026-12-12): what a client sends to a
// machine of that network goes on, and what it sends to the internet is
// answered "no route" as before.

var (
	// lan6 is the network of IPv6 that the machine of the hub of these
	// tests is in, mine6 its own address there, router6 and host6 two
	// machines of it, and down6 one that does not answer.
	lan6    = netip.MustParsePrefix("fd12:3456:789a:1::/64")
	mine6   = netip.MustParseAddr("fd12:3456:789a:1::99")
	router6 = netip.MustParseAddr("fd12:3456:789a:1::1")
	host6   = netip.MustParseAddr("fd12:3456:789a:1::50")
	down6   = netip.MustParseAddr("fd12:3456:789a:1::51")
	// elsewhere6 is in a network of the same kind that the machine is
	// not in.
	elsewhere6 = netip.MustParseAddr("fd12:3456:789a:2::50")
	// behind6 is a network behind a router of lan6, which the machine has
	// a route to, with far6 a machine of it; alone6 is one machine behind
	// a router, which the machine has a route of one address to.
	behind6 = netip.MustParsePrefix("fd12:3456:789a:7::/64")
	far6    = netip.MustParseAddr("fd12:3456:789a:7::50")
	alone6  = netip.MustParseAddr("fd12:3456:789a:9::9")
)

// asInterfaces is the networks as the interfaces of such a machine give
// them: of both families, with what is no network that a hub reaches.
func asInterfaces() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),             // of IPv4
		netip.MustParsePrefix("fe80::/64"),                // of the link alone
		lan6,                                              // the one
		netip.PrefixFrom(mine6, 64),                       // the same, not cut to the network
		netip.MustParsePrefix("fd12:3456:789a:1::77/128"), // a second address, alone
		netip.MustParsePrefix("fd00::/64"),                // the adapter of the tunnel is an interface too
		netip.MustParsePrefix("fd00::/48"),                // and what the tunnel is a part of
		netip.MustParsePrefix("::1/128"),                  // the loopback
		netip.MustParsePrefix("::ffff:192.0.2.0/120"),     // IPv4 written as IPv6
		netip.MustParsePrefix("ff02::/16"),                // multicast
		{},                                                // nothing
	}
}

// TestTheNetworksThatAHubReachesByItself: of what the interfaces give,
// only a network of IPv6 with more than one address, outside the tunnel,
// is near.
func TestTheNetworksThatAHubReachesByItself(t *testing.T) {
	got := networks6(asInterfaces(), tunnel, false)
	if want := []netip.Prefix{lan6}; !slices.Equal(got, want) {
		t.Fatalf("the networks that are near are %v; want %v", got, want)
	}
	if got := networks6(nil, tunnel, false); len(got) != 0 {
		t.Errorf("of no networks %v are near; want none", got)
	}
	// Of the routes of the machine one may be for one address: another
	// machine, behind a router. The rest is left out as before.
	routes := append(asInterfaces(), behind6, netip.PrefixFrom(alone6, 128), netip.MustParsePrefix("::/0"))
	want := []netip.Prefix{lan6, netip.MustParsePrefix("fd12:3456:789a:1::77/128"), behind6, netip.PrefixFrom(alone6, 128)}
	if got := networks6(routes, tunnel, true); !slices.Equal(got, want) {
		t.Fatalf("the networks that the routes make near are %v; want %v", got, want)
	}
}

// TestTheNetworksOfThisMachineAreThoseOfItsAddresses: what the system
// gives is read. Each network is one that an address of the machine is in.
func TestTheNetworksOfThisMachineAreThoseOfItsAddresses(t *testing.T) {
	nets, err := ownNetworks()
	if err != nil {
		t.Fatalf("the networks of this machine: %v", err)
	}
	own, err := ownAddresses()
	if err != nil {
		t.Fatalf("the addresses of this machine: %v", err)
	}
	for _, n := range nets {
		if !n.IsValid() || n != n.Masked() {
			t.Errorf("the network %v is not one", n)
			continue
		}
		if !slices.ContainsFunc(own, n.Contains) {
			t.Errorf("no address of this machine (%v) is in its network %v", own, n)
		}
	}
	t.Logf("the networks of this machine: %v; near for a hub: %v", nets, networks6(nets, tunnel, false))
}

// TestAHubWithoutAWayToTheIPv6InternetCarriesToItsOwnNetwork: the hub has
// no way to the IPv6 internet, and its machine is in a network of IPv6.
// A datagram and a connection of a client for a machine of that network
// go on. What is for the internet, and for a network that the machine is
// not in, is answered "no route" as before. The hub's own address there is
// still not reached by this way, and a machine of the network that does not
// answer is not tried again at once.
func TestAHubWithoutAWayToTheIPv6InternetCarriesToItsOwnNetwork(t *testing.T) {
	var mu sync.Mutex
	var open []net.Conn
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range open {
			c.Close()
		}
	})
	r := makeRigLocal(t, func(a netip.AddrPort) (net.Conn, error) {
		if a.Addr() != host6 {
			return nil, errors.New("i/o timeout")
		}
		ours, theirs := net.Pipe()
		mu.Lock()
		open = append(open, ours, theirs)
		mu.Unlock()
		return ours, nil
	}, []netip.Addr{hub, hub6})
	asked := 0
	r.d.opts.Way6 = func() error {
		asked++
		return errors.New("A socket operation was attempted to an unreachable network")
	}
	r.d.opts.Own = func() ([]netip.Addr, error) { return []netip.Addr{mine, mine6}, nil }
	r.d.opts.Networks = func() ([]netip.Prefix, error) { return asInterfaces(), nil }

	// told says that a packet was answered "no route" by the hub (what
	// the stack says of a connection that ended may come first).
	told := func() bool {
		t.Helper()
		for i := 0; i < 6; i++ {
			from, to, _, right, ok := noRoute(readRaw(t, r.d))
			if ok && right && from == hub6 && to == client6 {
				return true
			}
		}
		return false
	}
	// start makes a connection of the client to dst as far as the dial of
	// the hub: its SYN is answered in the name of dst, and its ACK makes
	// the hub dial.
	start := func(dst netip.Addr, port uint16) {
		t.Helper()
		r.from(tcp6Seg(client6, dst, port, 8080, seqOne, 0, syn, nil))
		answer := readRaw(t, r.d)
		if _, _, _, _, no := noRoute(answer); no {
			t.Fatalf("a connection to %s, in the network of the hub's own machine, was answered \"no route\"", dst)
		}
		if len(answer) < 60 || answer[6] != 6 || netip.AddrFrom16([16]byte(answer[8:24])) != dst ||
			answer[53]&syn == 0 {
			t.Fatalf("the client got % x; want the start of a connection from %s", answer, dst)
		}
		r.from(tcp6Seg(client6, dst, port, 8080, seqOne+1, binary.BigEndian.Uint32(answer[44:48])+1, ack, nil))
		want := netip.AddrPortFrom(dst, 8080)
		deadline := time.Now().Add(5 * time.Second)
		for !slices.Contains(r.dialed(), want) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if !slices.Contains(r.dialed(), want) {
			t.Fatalf("the hub dialed %v; want %s among them", r.dialed(), want)
		}
	}

	// A datagram for the router of the network, as a question to its
	// name service: it goes on, and the answer comes back.
	r.from(udp6Seg(client6, router6, 53001, 53, []byte("near?")))
	if !r.udp.waitWrote() {
		t.Fatalf("a datagram for %s, in the network of the hub's own machine, was not sent on "+
			"(the hub has no way to the IPv6 internet, and needs none for it)", router6)
	}
	if sentTo, at := r.udp.wrote(); len(sentTo) != 1 || sentTo[0] != "near?" ||
		at[0] != netip.AddrPortFrom(router6, 53) {
		t.Fatalf("the network was asked %q at %v; want \"near?\" at %s:53", sentTo, at, router6)
	}
	r.udp.given <- reply{netip.AddrPortFrom(router6, 53), []byte("answer")}
	if got := read(t, r.d); string(got.payload) != "answer" || got.src != router6 || got.dst != client6 {
		t.Fatalf("the client got %+v; want \"answer\" from %s", got, router6)
	}
	r.d.mu.Lock()
	nets := slices.Clone(r.d.nets)
	r.d.mu.Unlock()
	if !slices.Equal(nets, []netip.Prefix{lan6}) {
		t.Errorf("the hub takes %v for the networks of its machine; want %v", nets, lan6)
	}

	// A connection to a machine of the network is made, and dialed.
	start(host6, 40000)

	// The internet is answered "no route", as before, and so is a network
	// of the same kind that the machine is not in. Neither is dialed.
	r.from(tcp6Seg(client6, dns6, 40001, 443, seqOne, 0, syn, nil))
	if !told() {
		t.Fatalf("a connection to %s, in the internet, was not answered \"no route\"", dns6)
	}
	r.from(udp6Seg(client6, elsewhere6, 53002, 53, []byte("far?")))
	if !told() {
		t.Fatalf("a datagram for %s, in a network that the machine is not in, was not answered \"no route\"", elsewhere6)
	}
	// The system was asked once for the way to the internet, for all of this.
	if asked != 1 {
		t.Errorf("the system was asked %d times for the way to the IPv6 internet; want once", asked)
	}

	// The hub's own address in that network is not reached by this way
	// (the hub is reached at its address in the tunnel only).
	r.from(udp6Seg(client6, mine6, 53003, 53, []byte("to the hub itself")))
	time.Sleep(200 * time.Millisecond)
	if r.sentUDP("to the hub itself") != 0 {
		t.Error("a datagram to the hub's own address in its network was sent on")
	}

	// A machine of the network that does not answer: the connection is
	// tried once, and the next one is answered "no route" at once, so
	// that the client takes its address of IPv4 (lose6).
	start(down6, 40004)
	r.from(tcp6Seg(client6, down6, 40005, 8080, seqOne, 0, syn, nil))
	if !told() {
		t.Fatalf("after %s was not reached, the next connection to it was not answered \"no route\"", down6)
	}
	// The other machines of the network are reached as before.
	start(host6, 40006)

	for _, a := range r.dialed() {
		if a.Addr() != host6 && a.Addr() != down6 {
			t.Errorf("the hub dialed %s; want only %s and %s", a, host6, down6)
		}
	}
	said := 0
	for _, line := range r.logged() {
		if strings.Contains(line, "no way to the IPv6 internet") {
			said++
		}
	}
	if said != 1 {
		t.Errorf("the log %q says %d times that there is no way to the IPv6 internet; want once", r.logged(), said)
	}
}

// TestWithoutItsNetworksKnownAHubWithoutAWayCarriesNoIPv6: when the
// networks of the machine cannot be asked for, nothing is near: IPv6 is
// answered "no route" as before, the log says why, and IPv4 goes on.
func TestWithoutItsNetworksKnownAHubWithoutAWayCarriesNoIPv6(t *testing.T) {
	r := makeRigLocal(t, nil, []netip.Addr{hub, hub6})
	r.d.opts.Way6 = func() error { return errors.New("no route to host") }
	r.d.opts.Networks = func() ([]netip.Prefix, error) { return nil, errors.New("the interfaces are not read") }
	r.from(udp6Seg(client6, router6, 53001, 53, []byte("near?")))
	if from, _, _, right, ok := noRoute(readRaw(t, r.d)); !ok || !right || from != hub6 {
		t.Fatalf("with the networks of the machine not known, a datagram for %s was not answered \"no route\"", router6)
	}
	r.from(udpSeg(client, dns, 53002, 53, []byte("query?")))
	if !r.udp.waitWrote() {
		t.Fatal("a datagram of IPv4 was not sent on")
	}
	found := false
	for _, line := range r.logged() {
		found = found || strings.Contains(line, "the networks of this machine are not known")
	}
	if !found {
		t.Errorf("the log %q does not say that the networks of the machine are not known", r.logged())
	}
}

// TestAHubWithoutAWayCarriesToANetworkBehindARouter: the hub has no way to
// the IPv6 internet, and its machine has a route to a network of IPv6
// that it is not in, behind a router of its network, and a route of one
// address to one machine more. What a client sends there goes on. The
// rest is answered "no route": the routes are no way to everything.
func TestAHubWithoutAWayCarriesToANetworkBehindARouter(t *testing.T) {
	r := makeRigLocal(t, nil, []netip.Addr{hub, hub6})
	r.d.opts.Way6 = func() error { return errors.New("A socket operation was attempted to an unreachable network") }
	r.d.opts.Networks = func() ([]netip.Prefix, error) { return asInterfaces(), nil }
	r.d.opts.Routes = func() ([]netip.Prefix, error) {
		// As the table of the machine has them: the networks that it is in
		// are there too, and so is the tunnel.
		return append(asInterfaces(), behind6, netip.PrefixFrom(alone6, 128)), nil
	}
	sent := func(text string) bool {
		deadline := time.Now().Add(5 * time.Second)
		for r.sentUDP(text) == 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		return r.sentUDP(text) == 1
	}
	r.from(udp6Seg(client6, far6, 53001, 53, []byte("behind?")))
	if !sent("behind?") {
		t.Fatalf("a datagram for %s, in a network that the machine has a route to, was not sent on", far6)
	}
	r.from(udp6Seg(client6, alone6, 53002, 53, []byte("alone?")))
	if !sent("alone?") {
		t.Fatalf("a datagram for %s, which the machine has a route of one address to, was not sent on", alone6)
	}
	r.from(udp6Seg(client6, router6, 53003, 53, []byte("near?")))
	if !sent("near?") {
		t.Fatalf("a datagram for %s, in the network of the machine, was not sent on", router6)
	}
	for _, far := range []netip.Addr{elsewhere6, dns6} {
		r.from(udp6Seg(client6, far, 53004, 53, []byte("far?")))
		if from, _, _, right, ok := noRoute(readRaw(t, r.d)); !ok || !right || from != hub6 {
			t.Fatalf("a datagram for %s, which the machine has no route to, was not answered \"no route\"", far)
		}
	}
	if n := r.sentUDP("far?"); n != 0 {
		t.Errorf("a datagram for where the machine has no route was sent on %d times; want not", n)
	}
	// A machine of the tunnel is not near by a route either (S6-01).
	r.from(udp6Seg(client6, other6, 53005, 53, []byte("to another client")))
	time.Sleep(200 * time.Millisecond)
	if n := r.sentUDP("to another client"); n != 0 {
		t.Errorf("a datagram for another machine of the tunnel was sent on %d times; want not", n)
	}
}

// TestWithoutItsRoutesKnownAHubCarriesToTheNetworksItIsIn: when the routes
// of the machine cannot be read, the networks that it is in are near all
// the same, what is behind a router is not, and the log says why.
func TestWithoutItsRoutesKnownAHubCarriesToTheNetworksItIsIn(t *testing.T) {
	r := makeRigLocal(t, nil, []netip.Addr{hub, hub6})
	r.d.opts.Way6 = func() error { return errors.New("no route to host") }
	r.d.opts.Networks = func() ([]netip.Prefix, error) { return asInterfaces(), nil }
	r.d.opts.Routes = func() ([]netip.Prefix, error) { return nil, errors.New("the table is not read") }
	r.from(udp6Seg(client6, far6, 53001, 53, []byte("behind?")))
	if from, _, _, right, ok := noRoute(readRaw(t, r.d)); !ok || !right || from != hub6 {
		t.Fatalf("with the routes not known, a datagram for %s was not answered \"no route\"", far6)
	}
	r.from(udp6Seg(client6, router6, 53002, 53, []byte("near?")))
	if !r.udp.waitWrote() {
		t.Fatalf("with the routes not known, a datagram for %s, in the network of the machine, was not sent on", router6)
	}
	found := false
	for _, line := range r.logged() {
		found = found || strings.Contains(line, "the routes of this machine are not known")
	}
	if !found {
		t.Errorf("the log %q does not say that the routes of the machine are not known", r.logged())
	}
}
