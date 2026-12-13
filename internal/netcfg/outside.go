package netcfg

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// What keeps the hub outside a full tunnel (M6, part 2). The choice of the
// way is made here, without Windows, so that a test can follow it.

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

// isOneAddress says whether a route is for one address alone: /32 or /128.
func (f forward) isOneAddress() bool { return f.to.Bits() == f.to.Addr().BitLen() }

// sameWay says whether two routes go out of the same interface, to the
// same next hop. A route that is on the network of its interface has no
// next hop: the address itself is where its packets go.
func (f forward) sameWay(o forward) bool {
	return f.iface == o.iface && f.wayNext() == o.wayNext()
}

// wayNext is the next hop of a route, as it is compared: never the
// unspecified address.
func (f forward) wayNext() netip.Addr {
	if f.next.IsUnspecified() {
		return f.to.Addr().Unmap()
	}
	return f.next.Unmap()
}

// baseOutside is wayOutside over the routes that are not for one address:
// the way the machine sends to addr when no program pinned addr to a way
// of its own.
func baseOutside(table []forward, tunnel uint64, addr netip.Addr) (best forward, byDefault bool, ok bool) {
	base := make([]forward, 0, len(table))
	for _, f := range table {
		if !f.isOneAddress() {
			base = append(base, f)
		}
	}
	return wayOutside(base, tunnel, addr)
}

// errNoWay is that the machine has no way to an address without the
// tunnel.
var errNoWay = errors.New("the machine has no way to it without the tunnel")

// hostToKeep is the route of one address that keeps addr outside a tunnel
// with a route to everything, on the way the machine had without the
// tunnel. table is the routes of the machine with the tunnel passed over
// (tunnel is the interface of the tunnel).
//
// needed says whether such a route is to be made. It is not when a longer
// network keeps addr outside by itself. It is not when another program
// keeps addr outside by a route of one address of its own: that one is
// left alone, and is not taken off at "down". One that is there already
// and is the way of the machine is taken as right: a server that died left
// it, and it is taken off with the next "down".
//
// The error is errNoWay when the machine has no way to addr.
func hostToKeep(table []forward, tunnel uint64, addr netip.Addr) (host forward, needed bool, err error) {
	base, byDefault, ok := baseOutside(table, tunnel, addr)
	if !ok {
		return forward{}, false, fmt.Errorf("%w: %s", errNoWay, addr)
	}
	if !byDefault {
		return forward{}, false, nil // a longer network keeps it outside by itself
	}
	pins := pinsFor(table, tunnel, addr)
	if len(pins) > 0 {
		ours := forward{to: oneAddress(addr), next: base.next, iface: base.iface}
		if !slices.ContainsFunc(pins, ours.sameWay) {
			return forward{}, false, nil // another program keeps it outside by its own route
		}
	}
	next := base.next.Unmap()
	if next.IsUnspecified() {
		next = addr // on the network of the interface itself
	}
	return forward{to: oneAddress(addr), next: next, iface: base.iface}, true, nil
}

// pinsFor is every route of one address for addr, on any interface but the
// tunnel: what a program made to send to addr by a way of its own.
func pinsFor(table []forward, tunnel uint64, addr netip.Addr) []forward {
	var pins []forward
	for _, f := range table {
		if f.iface != tunnel && f.isOneAddress() && f.to.Contains(addr) {
			pins = append(pins, f)
		}
	}
	return pins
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
