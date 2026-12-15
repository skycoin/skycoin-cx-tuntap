package netcfg

import (
	"net/netip"
	"slices"
	"testing"
)

// TestTheNetworksOfIPv6ThatTheRoutesReach: of the routes of a machine, the
// stack is given the networks of IPv6 that the machine has a way to. The
// route to everything, a route for the machine itself, a route of an
// interface that is down and a route of IPv4 are not among them, and a
// network with two routes is there once.
func TestTheNetworksOfIPv6ThatTheRoutesReach(t *testing.T) {
	table := []route6{
		{to: netip.MustParsePrefix("::/0"), up: true},                                     // everything
		{to: netip.MustParsePrefix("fd12:3456:789a:1::/64"), up: true},                    // the network of the machine
		{to: netip.MustParsePrefix("fd12:3456:789a:1::99/128"), loopback: true, up: true}, // its own address
		{to: netip.MustParsePrefix("fd12:3456:789a:7::/64"), up: true},                    // behind a router
		{to: netip.MustParsePrefix("fd12:3456:789a:7::5/64"), up: true},                   // the same, not cut to the network
		{to: netip.MustParsePrefix("fd12:3456:789a:9::9/128"), up: true},                  // one machine, behind a router
		{to: netip.MustParsePrefix("fd12:3456:789a:8::/64"), up: false},                   // of an interface that is down
		{to: netip.MustParsePrefix("fe80::/64"), up: true},                                // of one link: the forwarder leaves it out
		{to: netip.MustParsePrefix("192.0.2.0/24"), up: true},                             // of IPv4
		{to: netip.MustParsePrefix("::ffff:192.0.2.0/120"), up: true},                     // IPv4 written as IPv6
		{}, // nothing
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("fd12:3456:789a:1::/64"),
		netip.MustParsePrefix("fd12:3456:789a:7::/64"),
		netip.MustParsePrefix("fd12:3456:789a:9::9/128"),
		netip.MustParsePrefix("fe80::/64"),
	}
	if got := reached6(table); !slices.Equal(got, want) {
		t.Fatalf("the networks that the routes reach are %v; want %v", got, want)
	}
	if got := reached6(nil); len(got) != 0 {
		t.Errorf("of no routes %v are reached; want none", got)
	}
}

// TestTheRoutesOfThisMachineAreRead: what the system gives is read. Where
// the routes are not read yet there are none; where they are, the route
// to everything is not among them.
func TestTheRoutesOfThisMachineAreRead(t *testing.T) {
	nets, err := Routes6()
	if err != nil {
		t.Fatalf("the routes of IPv6 of this machine: %v", err)
	}
	for _, n := range nets {
		if !n.IsValid() || n != n.Masked() || !n.Addr().Is6() || n.Bits() == 0 {
			t.Errorf("%v is among the networks that the routes reach; want networks of IPv6, and not everything", n)
		}
	}
	t.Logf("the networks of IPv6 that the routes of this machine reach: %v", nets)
}
