package state

import (
	"net/netip"
	"slices"
)

// What full-tunnel mode adds to the tunnel (M6, part 2): a route to
// everything, the DNS servers of the adapter, and the kill switch.

// DefaultDNS is the DNS servers of a full tunnel when config.json names
// none: of IPv4 and of IPv6, of two operators, so that one of them being
// gone does not take the names away. Like everything else in full-tunnel
// mode, they are reached through the tunnel.
var DefaultDNS = []netip.Addr{
	netip.MustParseAddr("1.1.1.1"),
	netip.MustParseAddr("8.8.8.8"),
	netip.MustParseAddr("2606:4700:4700::1111"),
	netip.MustParseAddr("2001:4860:4860::8888"),
}

// FullTunnel says whether all traffic goes through the tunnel: the routes
// have the default route of a family, 0.0.0.0/0 or ::/0.
func (c Config) FullTunnel() bool {
	return c.RoutesAll(netip.IPv4Unspecified()) || c.RoutesAll(netip.IPv6Unspecified())
}

// RoutesAll says whether the routes have the default route of the family
// of a.
func (c Config) RoutesAll(a netip.Addr) bool {
	var bits int
	if a.Is4() {
		bits = 32
	} else {
		bits = 128
	}
	for _, route := range c.Routes {
		if route.IsValid() && route.Bits() == 0 && route.Addr().BitLen() == bits {
			return true
		}
	}
	return false
}

// Reached says whether a is reached through the tunnel: a route has it.
func (c Config) Reached(a netip.Addr) bool {
	for _, route := range c.Routes {
		if route.IsValid() && route.Contains(a) {
			return true
		}
	}
	return false
}

// Servers are the DNS servers that the adapter of the tunnel gets: those
// of the file, or in full-tunnel mode, with none there, the defaults
// that the routes reach.
func (c Config) Servers() []netip.Addr {
	if len(c.DNS) > 0 {
		return c.DNS
	}
	if !c.FullTunnel() {
		return nil
	}
	var servers []netip.Addr
	for _, server := range DefaultDNS {
		if c.Reached(server) {
			servers = append(servers, server)
		}
	}
	return servers
}

// validateAdapterNetworks reports what cannot be used with "transport":
// "none" (M-Fixing, section 2.2).
//
// The stack sends nothing on into the network of the adapter, which is
// what the routes of the file have next to the route to everything
// (AdapterNetworks). Under capture that route to everything brings every
// other address of the adapter's network to the stack too, and sent on it
// would go out by the card, to wherever that network is there. So under
// capture the file has to name that network, and it has the address of
// the machine. Without capture nothing comes to the adapter that a route
// of the file does not name.
//
// A DNS server in the network of the adapter is asked, and nothing
// answers there before part 4: such a file is refused, captured or not.
func (c Config) validateAdapterNetworks() error {
	if !c.NoTransport() {
		return nil
	}
	nets := c.AdapterNetworks()
	if c.FullTunnel() {
		for _, address := range c.Addresses() {
			if !slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(address) }) {
				// For the error: the network such an address usually has.
				bits := 64
				if address.Is4() {
					bits = 24
				}
				return invalid(`"routes" has the route to everything and no network of the adapter. With `+
					`"transport": "none" one route that is not to everything has the address %s of this `+
					`machine, next to the route to everything, as ["0.0.0.0/0", %q]: nothing is sent `+
					`on into that network`, address, netip.PrefixFrom(address, bits).Masked())
			}
		}
	}
	for _, server := range c.DNS {
		if slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(server) }) {
			return invalid("dns %s is in the network of the adapter, where nothing answers it with "+
				`"transport": "none". Name a DNS server outside %v`, server, nets)
		}
	}
	return nil
}

// validateDNS reports what cannot be used as a DNS server of the tunnel.
func (c Config) validateDNS() error {
	for i, server := range c.DNS {
		switch {
		case !server.IsValid() || server.Zone() != "" || server.Is4In6():
			return invalid("dns %d is not an address: %s", i+1, server)
		case server.IsUnspecified() || server.IsLoopback() || server.IsMulticast() ||
			server.IsLinkLocalUnicast():
			return invalid("dns %s is an address that no DNS server is "+
				"reached at", server)
		case !c.Reached(server):
			return invalid("dns %s is not reached through the tunnel: no "+
				"route has it. It would be asked outside the tunnel, where "+
				"nothing is to go in full-tunnel mode", server)
		}
	}
	return nil
}
