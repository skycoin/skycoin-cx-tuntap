package netcfg

import "net/netip"

// The routes of the local networks under capture (M-Fixing, part 5,
// section 2.4): what a program of the machine sends to a network that it
// is in itself goes into the adapter, so that the lists and the program
// that decides decide of it, and the stack sends it on by the card. The
// choice of the networks is made here, without Windows, so that a test
// can follow it; the routes themselves are made in localnets_windows.go
// (rule C1).

// LocalNetRow is one address of the machine, as a table of them has it:
// the network of the address, the interface that holds it, whether that
// interface is up, and whether it is the loopback.
type LocalNetRow struct {
	Network  netip.Prefix
	Addr     netip.Addr
	Iface    uint64
	Up       bool
	Loopback bool
}

// localNetworks keeps the networks that the machine is in by a card, for
// the families that capture takes (all4 for 0.0.0.0/0, all6 for ::/0 in
// "routes"): of the addresses of a card that is up, not the adapter
// (iface tunnel), not the loopback, not a link-local one, one network
// each. The network is the one of the address, as the card has it.
func localNetworks(rows []LocalNetRow, tunnel uint64, all4, all6 bool) []netip.Prefix {
	var nets []netip.Prefix
	for _, row := range rows {
		n := row.Network
		if !n.IsValid() || row.Iface == tunnel || !row.Up || row.Loopback {
			continue
		}
		a := row.Addr
		if a.IsValid() && a.IsLinkLocalUnicast() {
			continue
		}
		if a.Is4() != n.Addr().Is4() {
			continue
		}
		if a.Is4() && !all4 || a.Is6() && !all6 {
			continue
		}
		n = n.Masked()
		if !slicesContains(nets, n) {
			nets = append(nets, n)
		}
	}
	slicesSortPrefixes(nets)
	return nets
}

// slicesContains says whether nets has p.
func slicesContains(nets []netip.Prefix, p netip.Prefix) bool {
	for _, one := range nets {
		if one == p {
			return true
		}
	}
	return false
}

// slicesSortPrefixes sorts the networks: of IPv4 before those of IPv6,
// by address and then by length, as the routes of the file are.
func slicesSortPrefixes(nets []netip.Prefix) {
	for i := 1; i < len(nets); i++ {
		for j := i; j > 0; j-- {
			a, b := nets[j-1], nets[j]
			if a.Addr().Is4() != b.Addr().Is4() {
				if a.Addr().Is4() {
					break
				}
				nets[j-1], nets[j] = b, a
				continue
			}
			if c := a.Addr().Compare(b.Addr()); c < 0 || (c == 0 && a.Bits() <= b.Bits()) {
				break
			}
			nets[j-1], nets[j] = b, a
		}
	}
}

// LocalRouter keeps the routes of the local networks on the adapter while
// the traffic of the machine is captured. The engine makes one for every
// adapter that comes up under capture, and closes it when the adapter
// goes.
type LocalRouter interface {
	// Start makes the routes now, and makes them anew while the machine
	// changes network, until Close. all4 and all6 say which families
	// capture takes. What cannot be made is said to whenError, and the
	// capture stays as it is: the network lock stops the local network
	// then.
	Start(all4, all6 bool, whenError func(error)) error
	// Close takes the routes that were made off, and ends the making
	// anew.
	Close()
}
