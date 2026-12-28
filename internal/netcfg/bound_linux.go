//go:build !android

package netcfg

import (
	"errors"
	"fmt"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// Bound makes the sockets of the stack (package forward) of a machine whose
// adapter has the route to everything. It is what the stack takes from its
// options: Dial, ListenPacket, ListenEcho and Way6 (bound.go).
//
// On Linux a socket is not bound to an interface: it gets a mark (SO_MARK).
// The rule of the routes of the adapter passes over what has it
// (netcfg_linux.go), so the kernel itself finds the way the machine has
// without the adapter: through all its rules and tables, and again when the
// machine changes its network. No copy of the table is kept, and nothing is
// watched.
type Bound struct{}

// NewBound makes a Bound. The adapter need not be named: its routes are
// passed over by the mark.
func NewBound(uint64) *Bound { return &Bound{} }

// Interface is the interface that carries dst without the adapter, as the
// kernel says it. The error is errNoWay when the machine has no way to it.
func (b *Bound) Interface(dst netip.Addr) (uint32, error) {
	index, err := wayOf(dst, Mark)
	switch {
	case err == nil:
		return index, nil
	case errors.Is(err, unix.ENETUNREACH), errors.Is(err, unix.EHOSTUNREACH),
		// A route that refuses: "prohibit" and "blackhole".
		errors.Is(err, unix.EACCES), errors.Is(err, unix.EINVAL),
		// The kernel has no IPv6.
		errors.Is(err, unix.EAFNOSUPPORT), errors.Is(err, unix.EOPNOTSUPP):
		return 0, fmt.Errorf("%w: %s", errNoWay, dst)
	}
	return 0, fmt.Errorf("asking the kernel for the way to %s: %w", dst, err)
}

// boundTo gives a socket the mark, and leaves the bits of other programs.
// The interface is not named: the kernel finds it for each packet.
func boundTo(string, uint32) func(syscall.RawConn) error {
	return func(c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, Mark)
		})
		if serr != nil {
			serr = fmt.Errorf("marking a socket of tuntap: %w", serr)
		}
		return errors.Join(err, serr)
	}
}

// Close ends nothing: nothing is kept.
func (b *Bound) Close() error { return nil }
