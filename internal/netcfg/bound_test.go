package netcfg

import (
	"net/netip"
	"testing"
)

// Which interface a socket of tuntap is bound to while the adapter has
// the route to everything (M-Fixing, section 2.3).

// The routes of a machine that captures: Ethernet is 192.168.1.0/24 with
// the gateway 192.168.1.1, Wi-Fi has a way to everything too, and the
// adapter has the route to everything and the local network. The index
// of an interface is not the identifier the table keeps (11 is not 7).
func tableOfACapture() []forward {
	return []forward{
		{to: netip.MustParsePrefix("0.0.0.0/0"), next: mustAddr("192.168.1.1"), iface: 11, metric: 25, index: 7},
		{to: netip.MustParsePrefix("192.168.1.0/24"), next: mustAddr("192.168.1.255"), iface: 11, metric: 281, index: 7},
		{to: netip.MustParsePrefix("0.0.0.0/0"), next: mustAddr("192.168.2.1"), iface: 12, metric: 50, index: 9},
		{to: netip.MustParsePrefix("192.168.2.0/24"), next: mustAddr("192.168.2.255"), iface: 12, metric: 281, index: 9},
		{to: netip.MustParsePrefix("0.0.0.0/0"), next: netip.IPv4Unspecified(), iface: 99, metric: 0, index: 3},
		{to: netip.MustParsePrefix("192.168.1.0/24"), next: netip.IPv4Unspecified(), iface: 99, metric: 0, index: 3},
		{to: netip.MustParsePrefix("::/0"), next: mustAddr("fe80::1"), iface: 11, metric: 25, index: 7},
	}
}

// TestASocketIsBoundToTheCardThatCarriesItsDestination: the routes of the
// adapter are passed over, and what is left carries the destination.
func TestASocketIsBoundToTheCardThatCarriesItsDestination(t *testing.T) {
	const tunnel = 99
	for _, c := range []struct {
		dst   string
		table []forward
		index uint32
	}{
		{"203.0.113.5", tableOfACapture(), 7},     // the internet: Ethernet, by its default route
		{"192.168.1.138", tableOfACapture(), 7},   // the local network, although the adapter has a route to it
		{"192.168.2.20", tableOfACapture(), 9},    // the network of Wi-Fi
		{"2001:db8::5", tableOfACapture(), 7},     // IPv6
		{"203.0.113.5", tableOfACapture()[3:], 0}, // only the adapter has a way: none without it
		{"203.0.113.5", tableOfACapture()[:1], 7}, // no adapter at all (0 is passed as the tunnel)
	} {
		var tunnelOf uint64 = tunnel
		if len(c.table) == 1 {
			tunnelOf = 0
		}
		index, ok := carried(c.table, tunnelOf, mustAddr(c.dst))
		if c.index == 0 {
			if ok {
				t.Errorf("to %s the socket is bound to interface %d; want no way without the adapter", c.dst, index)
			}
			continue
		}
		if !ok || index != c.index {
			t.Errorf("to %s the socket is bound to interface %d (found %v); want %d, the index of the card and not its identifier",
				c.dst, index, ok, c.index)
		}
	}
}

// TestNoIndexIsNoWay: a route whose interface has no index, as a system
// gives that has none, binds nothing.
func TestNoIndexIsNoWay(t *testing.T) {
	if index, ok := carried([]forward{{to: netip.MustParsePrefix("0.0.0.0/0"), iface: 11}}, 99,
		mustAddr("203.0.113.5")); ok || index != 0 {
		t.Errorf("a route with no index binds interface %d (found %v); want none", index, ok)
	}
}
