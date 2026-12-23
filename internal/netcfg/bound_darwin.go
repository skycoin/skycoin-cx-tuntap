//go:build darwin

package netcfg

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// Bound makes the sockets of the stack (package forward) of a machine whose
// adapter has the route to everything: each is bound to the interface of
// the way out before it connects (M-Fixing, section 2.3). It is what the
// stack takes from its options: Dial, ListenPacket, ListenEcho and Way6
// (bound.go). How a socket is bound, and how the table of routes is read
// and followed, is of macOS and is here.
//
// A socket is bound with IP_BOUND_IF for IPv4 and with IPV6_BOUND_IF for
// IPv6 (after Tailscale's net/netns/netns_darwin.go), and both take the
// index of the interface in the byte order of the machine. That is shown
// on a Mac without root (darwin_test.go, TestASocketIsBoundToTheInterface
// ItIsGiven): a socket of UDP bound to the card of the default route and
// connected to an address of the internet gets the address of the card;
// bound to the loopback, it cannot reach an address that is not on it.
//
// Which interface is asked for each socket: the one of the route that
// carries the destination when the routes of the adapter are passed over
// (wayOutside). A socket to the loopback is not bound.
//
// The table of routes is kept as a copy, and read again when the kernel
// says on its routing socket that a route, an address or an interface
// changed: a machine that goes from Wi-Fi to a cable is followed.
//
// The reading of the routing socket is one goroutine, which ends at Close
// (rule C3). It is started at the first socket: a Bound that makes none
// opens nothing.
type Bound struct {
	// tunnel is the interface of the adapter: its index. Its routes are
	// passed over. 0 when there is none.
	tunnel uint64
	stale  atomic.Bool
	// blind says that the routing socket cannot be read any more: then no
	// copy of the table is kept, and every socket reads it anew.
	blind atomic.Bool

	watchOnce sync.Once
	watchErr  error
	// startMu keeps socket and done, which watch makes and Close takes.
	startMu sync.Mutex
	// socket is the routing socket, once watch opened it; done is closed
	// when its goroutine ended.
	socket *os.File
	done   chan struct{}
	// closed says that Close was asked: no socket is opened after it.
	closed bool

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

// openRouteSocket opens the routing socket of the kernel. A test stands in
// for it.
var openRouteSocket = func() (*os.File, error) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	// Not blocking, so that Go polls the socket: its Close ends the Read
	// that waits, whatever thread is in it.
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "route"), nil
}

// watch opens the routing socket, once, and reads it in a goroutine of its
// own: the kernel writes a message on it whenever a route, an address or
// an interface changes, and the goroutine only says that the copy of the
// table is old. The next socket reads the table again.
func (b *Bound) watch() error {
	b.startMu.Lock()
	closed := b.closed
	b.startMu.Unlock()
	if closed {
		return errClosed
	}
	b.watchOnce.Do(func() {
		socket, err := openRouteSocket()
		if err != nil {
			b.watchErr = fmt.Errorf("opening the routing socket of the kernel: %w", err)
			return
		}
		done := make(chan struct{})
		b.startMu.Lock()
		defer b.startMu.Unlock()
		if b.closed { // Close came while the socket was opened
			b.watchErr = errors.Join(errClosed, socket.Close())
			return
		}
		b.socket, b.done = socket, done
		go b.read(socket, done)
	})
	return b.watchErr
}

// errClosed is what a Bound gives for a socket after its Close.
var errClosed = fmt.Errorf("the way out by the network card is closed: %w", net.ErrClosed)

// read is the goroutine of the routing socket. It ends when the socket is
// closed, which only Close does, or when the socket cannot be read any
// more: then the table is read for every socket (blind), so that a change
// of the network is still followed.
func (b *Bound) read(socket *os.File, done chan struct{}) {
	defer close(done)
	if err := readChanges(socket, func() { b.stale.Store(true) }); err != nil {
		b.blind.Store(true)
	}
}

// readChanges reads the routing socket, and calls changed when a message
// says that the table changed, or that messages were lost. It returns nil
// when the socket was closed, and else why it cannot be read any more.
func readChanges(socket *os.File, changed func()) error {
	buf := make([]byte, 2048)
	for {
		n, err := socket.Read(buf)
		switch {
		case err == nil:
			if !refused(buf[:n]) {
				changed()
			}
		case errors.Is(err, os.ErrClosed):
			return nil
		case errors.Is(err, unix.ENOBUFS):
			changed() // the kernel had no room for messages: some are lost
		case errors.Is(err, unix.EINTR), errors.Is(err, unix.EAGAIN):
		default:
			return err
		}
	}
}

// refused says whether a message of the routing socket is of a change that
// the kernel refused: every listener hears of it, and the table is as it
// was. Were it taken for a change, a route that cannot be made would be
// tried again and again by its own refusal (localnets.go).
func refused(msg []byte) bool {
	const at = 24 // rtm_errno in struct rt_msghdr
	if len(msg) < at+4 {
		return false
	}
	switch msg[3] {
	case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE:
		return binary.NativeEndian.Uint32(msg[at:]) != 0
	}
	return false
}

// Close ends the reading of the routing socket, and waits until it ended.
func (b *Bound) Close() error {
	b.startMu.Lock()
	socket, done := b.socket, b.done
	b.socket, b.done = nil, nil
	b.closed = true
	b.startMu.Unlock()
	if socket == nil {
		return nil
	}
	err := socket.Close()
	<-done
	return err
}

// routesOf reads the table of routes of one family, as netcfg keeps a
// route (routetable_darwin.go).
func routesOf(ipv4 bool) ([]forward, error) {
	table, err := readRoutes()
	if err != nil {
		return nil, fmt.Errorf("reading the routes of the machine: %w", err)
	}
	tunnels, err := pointToPoint()
	if err != nil {
		return nil, err
	}
	all := forwards(table, tunnels)
	out := make([]forward, 0, len(all))
	for _, f := range all {
		if f.to.Addr().Is4() == ipv4 {
			out = append(out, f)
		}
	}
	return out, nil
}

// is4 says whether a socket of Go is of IPv4, by its network. index4 names
// the networks that end in "4", and the three that name no family; the
// raw socket of the pings is "ip4:icmp", of IPv4 too.
func is4(network string) bool {
	return index4(network) || strings.HasPrefix(network, "ip4:")
}

// boundTo binds a socket of the family of network to the interface index,
// with IP_BOUND_IF for IPv4 and IPV6_BOUND_IF for IPv6. The index is in
// the byte order of the machine.
func boundTo(network string, index uint32) func(syscall.RawConn) error {
	return func(c syscall.RawConn) error {
		level, option := unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
		if is4(network) {
			level, option = unix.IPPROTO_IP, unix.IP_BOUND_IF
		}
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), level, option, int(index))
		})
		return errors.Join(err, serr)
	}
}

// unwatched says that nobody hears of a change of the table any more, so
// that it is read for every socket (bound.go).
func (b *Bound) unwatched() bool { return b.blind.Load() }
