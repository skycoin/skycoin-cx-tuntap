package netcfg

import (
	"errors"
	"net/netip"
	"testing"
)

// The way that keeps the hub outside a full tunnel (M6).

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// The routes of a machine with one network: Ethernet is 192.168.1.0/24 with
// the gateway 192.168.1.1, Wi-Fi has a way to everything too, and the
// tunnel has a route to everything.
func tableOfTheMachine() []forward {
	return []forward{
		{to: netip.MustParsePrefix("0.0.0.0/0"), next: mustAddr("192.168.1.1"), iface: 11, metric: 25},
		{to: netip.MustParsePrefix("192.168.1.0/24"), next: mustAddr("192.168.1.255"), iface: 11, metric: 25},
		{to: netip.MustParsePrefix("0.0.0.0/0"), next: mustAddr("192.168.2.1"), iface: 12, metric: 50},
		{to: netip.MustParsePrefix("192.168.2.0/24"), next: mustAddr("192.168.2.255"), iface: 12, metric: 50},
		{to: netip.MustParsePrefix("0.0.0.0/0"), next: netip.IPv4Unspecified(), iface: 99, metric: 0},
		{to: netip.MustParsePrefix("::/0"), next: mustAddr("fe80::1"), iface: 11, metric: 25},
	}
}

func TestTheWayOutsideIsTheLongestNetworkAndTheSmallestMetric(t *testing.T) {
	const tunnel = 99
	// The hub is not on a network of the machine: the way is the default
	// route with the smallest metric.
	best, byDefault, ok := wayOutside(tableOfTheMachine(), tunnel, mustAddr("203.0.113.5"))
	if !ok || !byDefault || best.next != mustAddr("192.168.1.1") || best.iface != 11 {
		t.Errorf("the way to 203.0.113.5 is %+v (default %v, found %v); want Ethernet and its gateway",
			best, byDefault, ok)
	}
	// The hub is on a network of the machine: that network is the way,
	// and it is no default route: nothing has to be kept.
	best, byDefault, ok = wayOutside(tableOfTheMachine(), tunnel, mustAddr("192.168.1.138"))
	if !ok || byDefault || best.to.String() != "192.168.1.0/24" || best.iface != 11 {
		t.Errorf("the way to 192.168.1.138 is %+v (default %v, found %v); want the network itself",
			best, byDefault, ok)
	}
	// The tunnel is passed over: asked again while the tunnel is up, the
	// way is still Ethernet.
	best, byDefault, ok = wayOutside(tableOfTheMachine(), tunnel, mustAddr("198.51.100.1"))
	if !ok || !byDefault || best.iface != 11 {
		t.Errorf("with the tunnel up, the way to 198.51.100.1 is %+v; want Ethernet", best)
	}
	// IPv6.
	best, byDefault, ok = wayOutside(tableOfTheMachine(), tunnel, mustAddr("2001:db8::5"))
	if !ok || !byDefault || best.iface != 11 {
		t.Errorf("the way to 2001:db8::5 is %+v; want Ethernet", best)
	}
}

// TestNoWayIsSaid: a hub that the machine cannot reach without the tunnel
// is an error, and not a tunnel that is made to itself.
func TestNoWayIsSaid(t *testing.T) {
	_, _, ok := wayOutside([]forward{
		{to: netip.MustParsePrefix("0.0.0.0/0"), next: netip.IPv4Unspecified(), iface: 99},
	}, 99, mustAddr("203.0.113.5"))
	if ok {
		t.Errorf("a way was found where the tunnel is the only route")
	}
	_, needed, err := hostToKeep([]forward{
		{to: netip.MustParsePrefix("0.0.0.0/0"), next: netip.IPv4Unspecified(), iface: 99},
	}, 99, mustAddr("203.0.113.5"))
	if needed || !errors.Is(err, errNoWay) {
		t.Errorf("hostToKeep says %v, %v; want no route and errNoWay", needed, err)
	}
}

// TestTheRouteOfOneAddressThatKeepsTheHubOutside: which route is made for
// a hub that the default route reaches, and when none is made.
func TestTheRouteOfOneAddressThatKeepsTheHubOutside(t *testing.T) {
	const tunnel = 99
	hub := mustAddr("203.0.113.5")
	want := forward{to: netip.MustParsePrefix("203.0.113.5/32"), next: mustAddr("192.168.1.1"), iface: 11}

	host, needed, err := hostToKeep(tableOfTheMachine(), tunnel, hub)
	if err != nil || !needed || host != want {
		t.Errorf("for a hub behind the default route: %+v, %v, %v; want %+v", host, needed, err, want)
	}
	// One that is there already, on the way of the machine, is right: a
	// server that died left it. It is given again, so that it is taken
	// off with the next "down".
	table := append(tableOfTheMachine(), want)
	if host, needed, err = hostToKeep(table, tunnel, hub); err != nil || !needed || host != want {
		t.Errorf("with the route there already: %+v, %v, %v; want %+v again", host, needed, err, want)
	}
	// While the tunnel is up its route to everything is passed over.
	table = append(table, forward{to: netip.MustParsePrefix("0.0.0.0/0"), iface: tunnel, metric: 1})
	if host, needed, err = hostToKeep(table, tunnel, hub); err != nil || !needed || host != want {
		t.Errorf("with the tunnel up: %+v, %v, %v; want %+v", host, needed, err, want)
	}
	// Another program keeps the hub outside by a route of its own: it is
	// left alone, and nothing is made.
	pin := forward{to: netip.MustParsePrefix("203.0.113.5/32"), next: mustAddr("192.168.2.1"), iface: 12}
	base := tableOfTheMachine()
	base[0].next = mustAddr("192.168.1.254") // the way of the machine is no longer the pin
	if host, needed, err = hostToKeep(append(base, pin), tunnel, hub); err != nil || needed {
		t.Errorf("with a route of another program: %+v, %v, %v; want none", host, needed, err)
	}
	// Both: ours from an earlier run, and one of another program with the
	// smaller metric. Ours is given again, as the pin is not the way of
	// the machine.
	theirs := pin
	theirs.next = mustAddr("192.168.1.1")
	theirs.metric = 0
	if host, needed, err = hostToKeep(append(table, theirs), tunnel, hub); err != nil || !needed || host != want {
		t.Errorf("with ours and one of another program: %+v, %v, %v; want %+v", host, needed, err, want)
	}
	// The hub is on a network of the machine: nothing is made.
	if host, needed, err = hostToKeep(tableOfTheMachine(), tunnel, mustAddr("192.168.1.138")); err != nil || needed {
		t.Errorf("for a hub on the network itself: %+v, %v, %v; want none", host, needed, err)
	}
	// IPv6.
	if host, needed, err = hostToKeep(tableOfTheMachine(), tunnel, mustAddr("2001:db8::5")); err != nil ||
		!needed || host.to.String() != "2001:db8::5/128" || host.iface != 11 {
		t.Errorf("for a hub of IPv6: %+v, %v, %v; want one address on Ethernet", host, needed, err)
	}
}

func TestRoutesAllSaysOfEachFamily(t *testing.T) {
	for _, c := range []struct {
		routes []string
		all4   bool
		all6   bool
	}{
		{[]string{"10.10.0.0/24"}, false, false},
		{[]string{"0.0.0.0/0"}, true, false},
		{[]string{"::/0"}, false, true},
		{[]string{"0.0.0.0/0", "::/0", "10.10.0.0/24"}, true, true},
		{[]string{"0.0.0.0/1", "128.0.0.0/1"}, false, false},
	} {
		routes := make([]netip.Prefix, 0, len(c.routes))
		for _, r := range c.routes {
			routes = append(routes, netip.MustParsePrefix(r))
		}
		if all4, all6 := routesAll(routes); all4 != c.all4 || all6 != c.all6 {
			t.Errorf("%v: routesAll says %v, %v; want %v, %v", c.routes, all4, all6, c.all4, c.all6)
		}
	}
}

func TestOfFamilyAndOneAddress(t *testing.T) {
	addrs := []netip.Addr{mustAddr("192.0.2.1"), mustAddr("2001:db8::1"), mustAddr("::ffff:192.0.2.2")}
	if got := ofFamily(addrs, true); len(got) != 1 || got[0] != addrs[0] {
		t.Errorf("of IPv4 gives %v; want %v", got, addrs[:1])
	}
	if got := ofFamily(addrs, false); len(got) != 2 || got[0] != addrs[1] || got[1] != addrs[2] {
		t.Errorf("of IPv6 gives %v; want the two others", got)
	}
	if got := oneAddress(mustAddr("192.0.2.1")).String(); got != "192.0.2.1/32" {
		t.Errorf("one address of IPv4 is %s; want /32", got)
	}
	if got := oneAddress(mustAddr("2001:db8::1")).String(); got != "2001:db8::1/128" {
		t.Errorf("one address of IPv6 is %s; want /128", got)
	}
}
