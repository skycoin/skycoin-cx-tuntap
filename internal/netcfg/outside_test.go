package netcfg

import (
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
