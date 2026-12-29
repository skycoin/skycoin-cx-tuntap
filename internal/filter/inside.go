package filter

import "net/netip"

// Addresses of IPv6 that stand for one of IPv4: a gateway on the way takes the
// address of IPv4 out of them, and that is where the packet goes. The networks
// are the same everywhere. A gateway of NAT64 may also have a network of its
// owner, which nothing in the address tells.
var (
	// nat64 is the network of NAT64 (RFC 6052): the address of IPv4 is the end.
	nat64 = netip.MustParsePrefix("64:ff9b::/96")
	// nat64Local is the one for networks of one's own (RFC 8215). Its owner
	// chooses how long the network is, and the address of IPv4 comes after it.
	nat64Local = netip.MustParsePrefix("64:ff9b:1::/48")
	// sixToFour is the network of 6to4 (RFC 3056).
	sixToFour = netip.MustParsePrefix("2002::/16")
)

// Inside is the addresses of IPv4 that addr, one of IPv6, may stand for, and
// none of any other address. There is more than one only where the address does
// not tell which it is.
func Inside(addr netip.Addr) []netip.Addr {
	if !addr.Is6() {
		return nil
	}
	b := addr.As16()
	switch {
	case nat64.Contains(addr):
		return []netip.Addr{netip.AddrFrom4([4]byte(b[12:]))}
	case sixToFour.Contains(addr):
		return []netip.Addr{netip.AddrFrom4([4]byte(b[2:]))}
	case nat64Local.Contains(addr):
		// After a network of 48, 56, 64 and 96 bits. The byte 8 is not part
		// of the address (RFC 6052, section 2.2).
		return []netip.Addr{
			netip.AddrFrom4([4]byte{b[6], b[7], b[9], b[10]}),
			netip.AddrFrom4([4]byte{b[7], b[9], b[10], b[11]}),
			netip.AddrFrom4([4]byte(b[9:])),
			netip.AddrFrom4([4]byte(b[12:])),
		}
	}
	return nil
}
