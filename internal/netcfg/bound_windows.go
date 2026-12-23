//go:build windows

package netcfg

import (
	"encoding/binary"
	"errors"
	"fmt"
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

// Bound makes the sockets of the stack (package forward) of a machine whose
// adapter has the route to everything: each is bound to the interface of
// the way out before it connects (M-Fixing, section 2.3). It is what the
// stack takes from its options: Dial, ListenPacket, ListenEcho and Way6
// (bound.go). How a socket is bound, and how the table of routes is read,
// is of Windows and is here.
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

// watch asks Windows, once, to say when the table of routes is not what it
// was. It is asked at the first socket: a Bound that makes none opens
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

// routesOf reads the table of routes of one family, as netcfg keeps a route.
func routesOf(ipv4 bool) ([]forward, error) {
	family := winipcfg.AddressFamily(windows.AF_INET6)
	if ipv4 {
		family = windows.AF_INET
	}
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

// unwatched is never so on Windows: the callbacks are registered, or watch
// fails.
func (b *Bound) unwatched() bool { return false }
