package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// What keeps the sockets of tuntap itself on the network card while the
// adapter has the route to everything (M-Fixing, part 1). By the routes
// alone a socket of tuntap would go into the adapter and come back to
// the stack that sent it. So every socket that the stack opens to send
// something on is bound to the interface of the way out, before it
// connects. The choice of the interface is made here, without a system,
// so that a test can follow it; the socket itself is bound in
// bound_windows.go and bound_darwin.go (rule C1), which also say how the
// table of routes is read, and how it is known that the table changed.

// carried is the interface that carries addr when the routes of the
// adapter (iface tunnel) are passed over: its index, as a socket option
// names it. table is the routes of the family of addr. false when the
// machine has no way to addr without the adapter.
func carried(table []forward, tunnel uint64, addr netip.Addr) (uint32, bool) {
	best, ok := wayOutside(table, tunnel, addr.Unmap())
	return best.index, ok && best.index != 0
}

// errNoWay is that the machine has no way to dst without the adapter.
var errNoWay = errors.New("the machine has no way to it without the adapter")

// probe6 is an address of the IPv6 internet that the table of routes is
// asked for (Bound.Way6), as the socket of package forward is.
const probe6 = "2001:4860:4860::8888"

// Interface is the interface that carries dst, as a socket is bound with
// it: its index, of a copy of the table of routes that is read again when
// the system says that the table changed. The error is errNoWay when the
// machine has no way to dst without the adapter.
func (b *Bound) Interface(dst netip.Addr) (uint32, error) {
	if err := b.watch(); err != nil {
		return 0, err
	}
	ipv4 := dst.Unmap().Is4()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stale.Swap(false) || b.unwatched() {
		b.table4, b.table6 = nil, nil
	}
	table := &b.table6
	if ipv4 {
		table = &b.table4
	}
	if *table == nil {
		read, err := routesOf(ipv4)
		if err != nil {
			return 0, err
		}
		*table = read
	}
	index, ok := carried(*table, b.tunnel, dst)
	if !ok {
		return 0, fmt.Errorf("%w: %s", errNoWay, dst)
	}
	return index, nil
}

// Control is for the Control of a dialer or of a listener of Go: it binds
// the socket to the interface that carries dst, before the socket
// connects. A socket to the loopback is not bound (M-Fixing, section 5.1).
func (b *Bound) Control(dst netip.Addr) func(string, string, syscall.RawConn) error {
	return func(network, _ string, c syscall.RawConn) error {
		if dst.IsLoopback() {
			return nil
		}
		index, err := b.Interface(dst)
		if err != nil {
			return err
		}
		return boundTo(network, index)(c)
	}
}

// Dial dials addr from a socket bound to the interface that carries it.
// It is what package forward takes as its Dial.
func (b *Bound) Dial(ctx context.Context, network string,
	addr netip.AddrPort) (net.Conn, error) {
	var dialer net.Dialer
	dialer.Control = b.Control(addr.Addr())
	return dialer.DialContext(ctx, network,
		net.JoinHostPort(addr.Addr().String(), fmt.Sprint(addr.Port())))
}

// ListenPacket opens a socket for a flow of UDP to dst: the family of dst,
// on the port that the system gives, bound to the interface that carries
// dst. It is what package forward takes as its ListenPacket. address is
// not used: the socket is for one destination, and the flow says which.
func (b *Bound) ListenPacket(network string, address *net.UDPAddr, dst netip.Addr) (net.PacketConn, error) {
	if address == nil {
		if dst.Unmap().Is4() {
			address = &net.UDPAddr{IP: net.IPv4zero}
		} else {
			address = &net.UDPAddr{IP: net.IPv6zero}
		}
	}
	var lc net.ListenConfig
	lc.Control = b.Control(dst)
	return lc.ListenPacket(context.Background(), network, address.String())
}

// defaultOf4 stands for the IPv4 internet when the card of the default
// route is asked for.
var defaultOf4 = netip.MustParseAddr("1.1.1.1")

// ListenEcho opens the raw socket of ICMP that the pings of IPv4 go out
// on (package forward, echo.go). It is what package forward takes as its
// ListenEcho. The socket is one for all the pings, so it is bound to the
// card that carries the default route when it is opened: a machine with
// two cards does not ping by the other one until "down" and "up".
func (b *Bound) ListenEcho(network, address string) (net.PacketConn, error) {
	card, err := b.Interface(defaultOf4)
	if err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	lc.Control = func(network, _ string, c syscall.RawConn) error {
		return boundTo(network, card)(c)
	}
	return lc.ListenPacket(context.Background(), network, address)
}

// Way6 says what keeps the card from the IPv6 internet: an error when the
// machine has no way to it without the adapter. It is what package
// forward takes as its Way6. The table of routes is asked, and not a
// socket that connects: by the routes alone that socket would find the
// route to everything of the adapter, and say that there is a way.
func (b *Bound) Way6() error {
	_, err := b.Interface(netip.MustParseAddr(probe6))
	return err
}
