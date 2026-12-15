package netcfg

import (
	"net/netip"
	"slices"
)

// The networks of IPv6 that the machine has a route to, which are reached
// without the internet (M6). Which routes count is said here, without
// Windows, so that a test can follow it.

// route6 is one route of IPv6 of the machine: the network it is for,
// whether it is for the machine itself, and whether its interface is up.
type route6 struct {
	to       netip.Prefix
	loopback bool
	up       bool
}

// Routes6 gives the networks of IPv6 that this machine has a route to, by
// an interface that is up: the networks it is in, and those behind a
// router. The route to everything is not one of them, and neither is what
// is for the machine itself. What a program sends there goes on without
// a way to the IPv6 internet (package forward, near6): found on the pair
// on 2026-12-12, where the line of a machine had IPv6 and no default
// route.
//
// On a system where the routes are not read yet it gives none.
func Routes6() ([]netip.Prefix, error) {
	table, err := routes6()
	if err != nil {
		return nil, err
	}
	return reached6(table), nil
}

// reached6 keeps, of the routes of the machine, the networks of IPv6 that
// it has a way to: not the route to everything, not a route for the
// machine itself, and not one of an interface that is down. Each network
// is there once.
func reached6(table []route6) []netip.Prefix {
	var nets []netip.Prefix
	for _, r := range table {
		to := r.to
		if !to.IsValid() || !to.Addr().Is6() || to.Addr().Is4In6() || to.Bits() == 0 ||
			r.loopback || !r.up {
			continue
		}
		if to = to.Masked(); !slices.Contains(nets, to) {
			nets = append(nets, to)
		}
	}
	return nets
}
