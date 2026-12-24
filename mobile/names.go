package mobile

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
)

// NamesAddresses are the addresses that the phone asks for names while the
// adapter is up. Nobody has them (RFC 5737, TEST-NET-1), and they are in no
// network of the adapter: the program asks the servers of the network of
// now in their place. So a change from Wi-Fi to mobile data needs no new
// adapter, although each has servers that the other does not reach.
//
// There are two, for the first and the second server of the network: when
// one does not answer, Android asks the other by itself.
//
// The lists and the program that decides see these addresses, and not those
// of the servers.
var NamesAddresses = []netip.Addr{
	netip.MustParseAddr("192.0.2.53"),
	netip.MustParseAddr("192.0.2.54"),
}

// errNoNames is that the network of now has no server of names.
var errNoNames = errors.New("the network of the phone has no server of names")

// server is the server that stands behind the address dst now. When dst is
// none of NamesAddresses it is dst itself, and names is false.
func (s *Networks) server(dst netip.Addr) (server netip.Addr, names bool, err error) {
	i := slices.Index(NamesAddresses, dst.Unmap())
	if i < 0 {
		return dst, false, nil
	}
	var servers []netip.Addr
	for _, a := range s.get().Names {
		// One of a link needs the name of the card, which is not known here.
		if a = a.Unmap(); a.IsValid() && !a.IsLinkLocalUnicast() {
			servers = append(servers, a)
		}
	}
	if len(servers) == 0 {
		return dst, true, errNoNames
	}
	return servers[i%len(servers)], true, nil
}

// dialFor is how long a connection of TCP is tried.
const dialFor = 20 * time.Second

// Sockets gives the stack the sockets that it sends on with. They are plain
// ones: Android keeps the sockets of the app out of the adapter, because
// the app left itself out of the capture.
func (s *Networks) Sockets(o *forward.Options) {
	o.Dial = func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
		server, names, err := s.server(addr.Addr())
		if err != nil {
			return nil, err
		}
		if names {
			// The server may be of the other family.
			network, addr = "tcp", netip.AddrPortFrom(server, addr.Port())
		}
		d := net.Dialer{Timeout: dialFor}
		return d.DialContext(ctx, network, addr.String())
	}
	o.ListenPacket = func(network string, addr *net.UDPAddr, dst netip.Addr) (net.PacketConn, error) {
		server, names, err := s.server(dst)
		if err != nil {
			return nil, err
		}
		if !names {
			return net.ListenUDP(network, addr)
		}
		any := &net.UDPAddr{IP: net.IPv4zero}
		if network = "udp4"; server.Is6() {
			network, any = "udp6", &net.UDPAddr{IP: net.IPv6unspecified}
		}
		c, err := net.ListenUDP(network, any)
		if err != nil {
			return nil, err
		}
		return &namesConn{UDPConn: c, asked: dst, server: server}, nil
	}
}

// namesConn is the socket of one flow of UDP to an address of
// NamesAddresses. What goes to asked goes to server, and what comes from
// server comes from asked: the stack gives back only what comes from where
// the flow went.
type namesConn struct {
	*net.UDPConn
	asked, server netip.Addr
}

var errNotAsked = errors.New("not the address that the flow was made to")

func (c *namesConn) WriteTo(b []byte, to net.Addr) (int, error) {
	udp, ok := to.(*net.UDPAddr)
	if !ok || udp.AddrPort().Addr().Unmap() != c.asked {
		return 0, errNotAsked
	}
	return c.WriteToUDPAddrPort(b, netip.AddrPortFrom(c.server, udp.AddrPort().Port()))
}

func (c *namesConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, from, err := c.ReadFromUDPAddrPort(b)
		if err != nil {
			return n, nil, err
		}
		if from.Addr().Unmap() == c.server {
			return n, net.UDPAddrFromAddrPort(netip.AddrPortFrom(c.asked, from.Port())), nil
		}
	}
}
