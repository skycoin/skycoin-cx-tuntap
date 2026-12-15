package netcfg

import (
	"net/netip"
)

// The choice of the way out, made here without Windows so that a test can
// follow it: the interface that carries an address when the routes of the
// adapter are passed over (carried, in bound.go; M-Fixing, part 1).

// forward is one route of a table of routes: the network it is for, where
// its packets go next, the interface they go out of, and its metric.
type forward struct {
	to     netip.Prefix
	next   netip.Addr
	iface  uint64
	metric uint32
	// index is the number of the interface as a socket option names it
	// on Windows (Bound): 0 where the system has none.
	index uint32
}

// wayOutside is the route that carries addr when the routes of the adapter
// are passed over: the one with the longest network that has addr, and of
// those the one with the smallest metric. The routes of the adapter itself
// (iface tunnel) are passed over: with a route to everything on it, they
// would say that the adapter is the way.
func wayOutside(table []forward, tunnel uint64, addr netip.Addr) (best forward, ok bool) {
	for _, f := range table {
		if f.iface == tunnel || !f.to.IsValid() || !f.to.Contains(addr) {
			continue
		}
		if !ok || f.to.Bits() > best.to.Bits() ||
			(f.to.Bits() == best.to.Bits() && f.metric < best.metric) {
			best, ok = f, true
		}
	}
	return best, ok
}

// routesAll says whether routes have the default route of each family:
// 0.0.0.0/0 and ::/0.
func routesAll(routes []netip.Prefix) (all4, all6 bool) {
	for _, route := range routes {
		switch {
		case route.Bits() == 0 && route.Addr().Is4():
			all4 = true
		case route.Bits() == 0 && route.Addr().Is6():
			all6 = true
		}
	}
	return all4, all6
}

// ofFamily gives the addresses of the family of IPv4, or of IPv6.
func ofFamily(addrs []netip.Addr, ipv4 bool) []netip.Addr {
	var out []netip.Addr
	for _, addr := range addrs {
		if addr.Is4() == ipv4 {
			out = append(out, addr)
		}
	}
	return out
}
