package netcfg

import "net/netip"

// What keeps the hub outside a full tunnel (M6, part 2). The choice of the
// way is made here, without Windows, so that a test can follow it.

// forward is one route of a table of routes: the network it is for, where
// its packets go next, the interface they go out of, and its metric.
type forward struct {
	to     netip.Prefix
	next   netip.Addr
	iface  uint64
	metric uint32
}

// wayOutside is the route that carries addr when the tunnel has no route to
// everything: the one with the longest network that has addr, and of those
// the one with the smallest metric. The routes of the tunnel itself (iface
// tunnel) are passed over: when this is asked again while the tunnel is
// up, they would say that the tunnel is the way.
//
// byDefault says whether that route is a default route. Then a route of
// one address is needed to keep addr outside the tunnel; a route with a
// longer network keeps it there by itself.
func wayOutside(table []forward, tunnel uint64, addr netip.Addr) (best forward, byDefault bool, ok bool) {
	for _, f := range table {
		if f.iface == tunnel || !f.to.IsValid() || !f.to.Contains(addr) {
			continue
		}
		if !ok || f.to.Bits() > best.to.Bits() ||
			(f.to.Bits() == best.to.Bits() && f.metric < best.metric) {
			best, ok = f, true
		}
	}
	return best, ok && best.to.Bits() == 0, ok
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

// oneAddress is the network of one address: /32 for IPv4 and /128 for IPv6.
func oneAddress(addr netip.Addr) netip.Prefix {
	return netip.PrefixFrom(addr, addr.BitLen())
}
