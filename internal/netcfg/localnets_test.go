package netcfg

import (
	"net/netip"
	"testing"
)

// The networks that the machine is in by a card (M-Fixing, part 5,
// section 2.4): of the addresses of a card that is up, not the adapter,
// not the loopback, not a link-local one, one network each, of the
// families that capture takes.

// localTable is the addresses of a machine that is in two networks: one
// of IPv4 and one of IPv6, on a card that is up (iface 7), with the
// addresses that are not taken beside them, and the adapter (iface 99).
func localTable() []LocalNetRow {
	return []LocalNetRow{
		{Network: netip.MustParsePrefix("192.168.71.0/24"), Addr: netip.MustParseAddr("192.168.71.165"), Iface: 7, Up: true},
		{Network: netip.MustParsePrefix("192.168.71.0/24"), Addr: netip.MustParseAddr("192.168.71.166"), Iface: 7, Up: true},
		{Network: netip.MustParsePrefix("fd00::/64"), Addr: netip.MustParseAddr("fd00::141"), Iface: 7, Up: true},
		{Network: netip.MustParsePrefix("169.254.0.0/16"), Addr: netip.MustParseAddr("169.254.3.4"), Iface: 7, Up: true},
		{Network: netip.MustParsePrefix("fe80::/64"), Addr: netip.MustParseAddr("fe80::1"), Iface: 7, Up: true},
		{Network: netip.MustParsePrefix("10.10.0.0/24"), Addr: netip.MustParseAddr("10.10.0.2"), Iface: 99, Up: true},
		{Network: netip.MustParsePrefix("fd00:10::/64"), Addr: netip.MustParseAddr("fd00:10::2"), Iface: 99, Up: true},
		{Network: netip.MustParsePrefix("172.16.5.0/24"), Addr: netip.MustParseAddr("172.16.5.9"), Iface: 8, Up: false},
		{Network: netip.MustParsePrefix("127.0.0.0/8"), Addr: netip.MustParseAddr("127.0.0.1"), Iface: 1, Up: true, Loopback: true},
	}
}

// TestTheLocalNetworksOfATable says which networks are taken of a table:
// what a card holds, and none of what is not a card's.
func TestTheLocalNetworksOfATable(t *testing.T) {
	got := localNetworks(localTable(), 99, true, true)
	want := []netip.Prefix{
		netip.MustParsePrefix("192.168.71.0/24"),
		netip.MustParsePrefix("fd00::/64"),
	}
	if len(got) != len(want) {
		t.Fatalf("the local networks are %v; want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("the local network %d is %s; want %s", i, got[i], want[i])
		}
	}
}

// TestTheLocalNetworksByFamily: of IPv6 only when ::/0 is in "routes",
// and of IPv4 only when 0.0.0.0/0 is.
func TestTheLocalNetworksByFamily(t *testing.T) {
	if got := localNetworks(localTable(), 99, true, false); len(got) != 1 ||
		got[0] != netip.MustParsePrefix("192.168.71.0/24") {
		t.Errorf("without ::/0 the local networks are %v; want the one of IPv4", got)
	}
	if got := localNetworks(localTable(), 99, false, true); len(got) != 1 ||
		got[0] != netip.MustParsePrefix("fd00::/64") {
		t.Errorf("without 0.0.0.0/0 the local networks are %v; want the one of IPv6", got)
	}
	if got := localNetworks(localTable(), 99, false, false); len(got) != 0 {
		t.Errorf("with no route to everything the local networks are %v; want none", got)
	}
}

// TestTheLocalNetworksOfTheAdapter: the networks of the adapter itself,
// and its second address, are never taken: what a program sends there is
// for the adapter, and not for the card.
func TestTheLocalNetworksOfTheAdapter(t *testing.T) {
	got := localNetworks(localTable(), 99, true, true)
	for _, n := range got {
		if n == netip.MustParsePrefix("10.10.0.0/24") || n == netip.MustParsePrefix("fd00:10::/64") {
			t.Errorf("the network %s of the adapter is taken; want only the networks of cards", n)
		}
	}
}
