package netcfg

import (
	"net/netip"
	"testing"
)

// The way out when the routes of the adapter are passed over (M-Fixing,
// part 1; it chose before how a hub was kept outside a full tunnel, M6).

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
	// The address is not on a network of the machine: the way is the
	// default route with the smallest metric.
	best, ok := wayOutside(tableOfTheMachine(), tunnel, mustAddr("203.0.113.5"))
	if !ok || best.next != mustAddr("192.168.1.1") || best.iface != 11 {
		t.Errorf("the way to 203.0.113.5 is %+v (found %v); want Ethernet and its gateway", best, ok)
	}
	// The address is on a network of the machine: that network is the
	// way.
	best, ok = wayOutside(tableOfTheMachine(), tunnel, mustAddr("192.168.1.138"))
	if !ok || best.to.String() != "192.168.1.0/24" || best.iface != 11 {
		t.Errorf("the way to 192.168.1.138 is %+v (found %v); want the network itself", best, ok)
	}
	// The adapter is passed over: with its route to everything, the way
	// is still Ethernet.
	best, ok = wayOutside(tableOfTheMachine(), tunnel, mustAddr("198.51.100.1"))
	if !ok || best.iface != 11 {
		t.Errorf("with the route to everything on the adapter, the way to 198.51.100.1 is %+v; want Ethernet", best)
	}
	// IPv6.
	best, ok = wayOutside(tableOfTheMachine(), tunnel, mustAddr("2001:db8::5"))
	if !ok || best.iface != 11 {
		t.Errorf("the way to 2001:db8::5 is %+v; want Ethernet", best)
	}
}

// TestNoWayIsSaid: an address that the machine cannot reach without the
// adapter has no way, and the socket is not bound.
func TestNoWayIsSaid(t *testing.T) {
	_, ok := wayOutside([]forward{
		{to: netip.MustParsePrefix("0.0.0.0/0"), next: netip.IPv4Unspecified(), iface: 99},
	}, 99, mustAddr("203.0.113.5"))
	if ok {
		t.Errorf("a way was found where the adapter is the only route")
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

func TestOfFamily(t *testing.T) {
	addrs := []netip.Addr{mustAddr("192.0.2.1"), mustAddr("2001:db8::1"), mustAddr("::ffff:192.0.2.2")}
	if got := ofFamily(addrs, true); len(got) != 1 || got[0] != addrs[0] {
		t.Errorf("of IPv4 gives %v; want %v", got, addrs[:1])
	}
	if got := ofFamily(addrs, false); len(got) != 2 || got[0] != addrs[1] || got[1] != addrs[2] {
		t.Errorf("of IPv6 gives %v; want the two others", got)
	}
}
