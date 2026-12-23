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

// RouteOfDNS says whether route is the route of a DNS server of the file
// alone, of its one address. "capture off" makes such a route for a server
// that only the route to everything reached.
func (c Config) RouteOfDNS(route netip.Prefix) bool {
	return route.IsValid() && route.IsSingleIP() && slices.Contains(c.DNS, route.Addr())
}

// RoutedDNS are the DNS servers of the file that have a route of their own.
func (c Config) RoutedDNS() []netip.Addr {
	var servers []netip.Addr
	for _, route := range c.Routes {
		if c.RouteOfDNS(route) {
			servers = append(servers, route.Addr())
		}
	}
	return servers
}

// TuntapAddresses are the addresses of tuntap itself in the network(s) of
// the adapter, where open ports of CX programs answer (M-Fixing, part 4,
// section 5.3). In each family that the adapter has, it is the first host
// address (network + 1) of the narrowest non-default route containing the
// machine's adapter address of that family (10.10.0.1 in 10.10.0.0/24,
// fd00::1 in fd00::/64); if the machine itself holds network + 1, it is
// network + 2. A prefix with no room for two distinct host addresses
// (> /30 for IPv4, > /126 for IPv6) yields no address.
func (c Config) TuntapAddresses() []netip.Addr {
	nets := c.AdapterNetworks()
	var out []netip.Addr
	for _, local := range c.Addresses() {
		var best netip.Prefix
		for _, n := range nets {
			if n.Addr().Is4() == local.Is4() && n.Contains(local) {
				if !best.IsValid() || n.Bits() > best.Bits() {
					best = n
				}
			}
		}
		if !best.IsValid() {
			continue
		}
		if addr, ok := tuntapAddressIn(best, local); ok {
			out = append(out, addr)
		}
	}
	return out
}

// tuntapAddressIn is the address of tuntap in net when this machine's adapter
// address is local.
func tuntapAddressIn(net netip.Prefix, local netip.Addr) (netip.Addr, bool) {
	if net.Addr().Is4() {
		if net.Bits() > 30 {
			return netip.Addr{}, false
		}
	} else if net.Bits() > 126 {
		return netip.Addr{}, false
	}
	addr := net.Masked().Addr().Next()
	if addr == local {
		addr = addr.Next()
	}
	if !net.Contains(addr) {
		return netip.Addr{}, false
	}
	return addr, true
}

// validateAdapterNetworks reports what cannot be used since the adapter
// ends in the program (M-Fixing, section 2.2).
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
	nets := c.AdapterNetworks()
	if c.FullTunnel() {
		for _, address := range c.Addresses() {
			if !slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(address) }) {
				// For the error: the network such an address usually has.
				bits := 64
				if address.Is4() {
					bits = 24
				}
				return invalid(`"routes" has the route to everything and no network of the adapter: one `+
					`route that is not to everything has the address %s of this machine, next `+
					`to the routes to everything, as ["0.0.0.0/0", %q]. Nothing is sent on `+
					`into that network`, address, netip.PrefixFrom(address, bits).Masked())
			}
		}
	}
	for _, server := range c.DNS {
		if slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(server) }) {
			return invalid("dns %s is in the network of the adapter, where nothing answers it. "+
				"Name a DNS server outside %v", server, nets)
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
			return invalid("dns %s is not reached through the adapter: no "+
				"route has it. It would be asked around the adapter, where "+
				"nothing is to go under capture", server)
		}
	}
	return nil
}
