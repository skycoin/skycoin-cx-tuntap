//go:build windows

package netcfg

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg/winipcfg"
)

// The options of Winsock that make a socket leave by one interface
// (ws2ipdef.h). IP_UNICAST_IF takes the index of the interface in the byte
// order of the network, and IPV6_UNICAST_IF in that of the machine. Neither
// is in golang.org/x/sys/windows.
const (
	ipUnicastIf   = 31
	ipv6UnicastIf = 31
)

// probe6 is an address of the IPv6 internet that the table of routes is
// asked for (Bound.Way6), as the socket of package forward is.
const probe6 = "2001:4860:4860::8888"

// Bound makes the sockets of the stack (package forward) of a machine whose
// adapter has the route to everything: each is bound to the interface of
// the way out before it connects (M-Fixing, section 2.3). It is what the
// stack takes from its options: Dial, ListenPacket, ListenEcho and Way6.
//
// Which interface is asked for each socket: the one of the route that
// carries the destination when the routes of the adapter are passed over
// (wayOutside). A socket to the loopback is not bound.
//
// The table of routes is kept as a copy, and read again when Windows says
// that a route, an address or an interface changed: a machine that goes
// from Wi-Fi to a cable is followed.
//
// Nothing runs in a Bound of its own. Windows calls back on a thread of its
// own, and the callback only says that the copy is old: the next socket
// reads the table again. Close ends the asking of Windows (rule C3).
type Bound struct {
	// tunnel is the interface of the adapter, as Windows knows it (its
	// LUID): its routes are passed over. 0 when there is none.
	tunnel uint64
	stale  atomic.Bool

	watchOnce sync.Once
	watchErr  error
	watched   []*winipcfg.RouteChangeCallback
	addresses *winipcfg.UnicastAddressChangeCallback
	ifaces    *winipcfg.InterfaceChangeCallback

	closed atomic.Bool

	mu     sync.Mutex
	table4 []forward
	table6 []forward
}

// NewBound makes a Bound that passes the routes of the adapter tunnel
// over. tunnel is what TunnelID gives; 0 when there is no adapter.
func NewBound(tunnel uint64) *Bound {
	b := &Bound{tunnel: tunnel}
	b.stale.Store(true)
	return b
}

// watch asks Windows, once, to say when the table of routes is not what
// it was. It is asked at the first socket: a Bound that makes none opens
// nothing.
func (b *Bound) watch() error {
	b.watchOnce.Do(func() {
		changed := func() { b.stale.Store(true) }
		routes, err := winipcfg.RegisterRouteChangeCallback(
			func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2) { changed() })
		if err != nil {
			b.watchErr = fmt.Errorf("asking Windows to say when a route changes: %w", err)
			return
		}
		b.watched = []*winipcfg.RouteChangeCallback{routes}
		addresses, err := winipcfg.RegisterUnicastAddressChangeCallback(
			func(winipcfg.MibNotificationType, *winipcfg.MibUnicastIPAddressRow) { changed() })
		if err != nil {
			b.watchErr = fmt.Errorf("asking Windows to say when an address changes: %w", err)
			return
		}
		b.addresses = addresses
		ifaces, err := winipcfg.RegisterInterfaceChangeCallback(
			func(winipcfg.MibNotificationType, *winipcfg.MibIPInterfaceRow) { changed() })
		if err != nil {
			// Without it a card that comes up or goes down without a
			// route of its own changing is seen at the next route that
			// changes: said, and gone by.
			b.watchErr = fmt.Errorf("asking Windows to say when an interface changes: %w", err)
			return
		}
		b.ifaces = ifaces
	})
	return b.watchErr
}

// Close ends the asking of Windows. What is asked already is answered.
func (b *Bound) Close() error {
	b.closed.Store(true)
	var errs []error
	for _, c := range b.watched {
		errs = append(errs, c.Unregister())
	}
	if b.addresses != nil {
		errs = append(errs, b.addresses.Unregister())
	}
	if b.ifaces != nil {
		errs = append(errs, b.ifaces.Unregister())
	}
	b.watched, b.addresses, b.ifaces = nil, nil, nil
	return errors.Join(errs...)
}

// errNoWay is that the machine has no way to dst without the adapter.
var errNoWay = errors.New("the machine has no way to it without the adapter")

// Interface is the interface that carries dst, as a socket is bound with
// it: its index, of a copy of the table of routes that is read again when
// Windows says that the table changed. The error is errNoWay when the
// machine has no way to dst without the adapter.
func (b *Bound) Interface(dst netip.Addr) (uint32, error) {
	if err := b.watch(); err != nil {
		return 0, err
	}
	ipv4 := dst.Unmap().Is4()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stale.Swap(false) {
		b.table4, b.table6 = nil, nil
	}
	table := &b.table6
	var family winipcfg.AddressFamily = windows.AF_INET6
	if ipv4 {
		table, family = &b.table4, windows.AF_INET
	}
	if *table == nil {
		read, err := routesOf(family)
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

// routesOf reads the table of routes of one family, as netcfg keeps a route.
func routesOf(family winipcfg.AddressFamily) ([]forward, error) {
	table, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return nil, fmt.Errorf("reading the routes of the machine: %w", err)
	}
	out := make([]forward, 0, len(table))
	for i := range table {
		out = append(out, forward{
			to: table[i].DestinationPrefix.Prefix(), next: table[i].NextHop.Addr(),
			iface: uint64(table[i].InterfaceLUID), metric: table[i].Metric,
			index: table[i].InterfaceIndex})
	}
	return out, nil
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

// boundTo binds a socket of the family of network to the interface index:
// for IPv4 with IP_UNICAST_IF, in the byte order of the network, and for
// IPv6 with IPV6_UNICAST_IF, in the byte order of the machine.
func boundTo(network string, index uint32) func(syscall.RawConn) error {
	return func(c syscall.RawConn) error {
		level, option, value := windows.IPPROTO_IPV6, ipv6UnicastIf, int(index)
		if index4(network) {
			level, option = windows.IPPROTO_IP, ipUnicastIf
			value = int(binary.NativeEndian.Uint32(binary.BigEndian.AppendUint32(nil, index)))
		}
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = windows.SetsockoptInt(windows.Handle(fd), level, option, value)
		})
		return errors.Join(err, serr)
	}
}

// index4 says whether a socket of Go is of IPv4, by its network.
func index4(network string) bool {
	switch network {
	case "tcp", "udp", "ip", "ip4", "tcp4", "udp4":
		return true
	}
	return len(network) > 0 && network[len(network)-1] == '4'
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

// defaultOf4 stands for the IPv4 internet when the card of the default
// route is asked for.
var defaultOf4 = netip.MustParseAddr("1.1.1.1")

// Way6 says what keeps the card from the IPv6 internet: an error when the
// machine has no way to it without the adapter. It is what package
// forward takes as its Way6. The table of routes is asked, and not a
// socket that connects: by the routes alone that socket would find the
// route to everything of the adapter, and say that there is a way.
func (b *Bound) Way6() error {
	_, err := b.Interface(netip.MustParseAddr(probe6))
	return err
}
