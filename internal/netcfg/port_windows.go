//go:build windows

package netcfg

import (
	"context"
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/windows"
)

// soExclusiveAddrUse is SO_EXCLUSIVEADDRUSE, which x/sys/windows does not
// name: in winsock.h it is the complement of SO_REUSEADDR.
const soExclusiveAddrUse = ^windows.SO_REUSEADDR

// UDPPortFree says whether a hub can listen on the UDP port: nil when it
// can. The transport asks before WireGuard binds the port.
//
// Windows lets a second socket bind a UDP port that another one has, and
// the two share it: a packet goes to one of them, with no word to anybody
// (Microsoft, "Using SO_REUSEADDR and SO_EXCLUSIVEADDRUSE"). WireGuard
// binds without SO_EXCLUSIVEADDRUSE, so its bind does not fail then.
//
// So the port is asked for first, with SO_EXCLUSIVEADDRUSE: that bind
// fails when anything has the port. The socket is one for IPv4 and for IPv6
// together, as the sockets of most programs are, Go's among them, and
// Windows makes the checks of such a socket on both stacks. Asked with one
// socket for IPv4 and one for IPv6, a port was said to be free that a
// program had (seen on a runner of GitHub, in
// TestStartFailsWhenThePortIsTaken).
//
// The socket of WireGuard stays as WireGuard makes it, so this is asked
// once, before WireGuard binds. Of a socket that comes later it says
// nothing. On a runner of GitHub, one of another account could not bind
// the port of a hub that was up: Windows said "Only one usage of each
// socket address".
func UDPPortFree(port uint16) error {
	holder, err := listenExclusive(port)
	if err != nil {
		return err
	}
	return holder.Close()
}

// listenExclusive makes a UDP socket on the port, for IPv4 and for IPv6,
// that lets no other socket bind it, as a program does that means to own a
// port. The caller closes it.
func listenExclusive(port uint16) (net.PacketConn, error) {
	var lc net.ListenConfig
	lc.Control = func(_, _ string, c syscall.RawConn) error {
		var err error
		c.Control(func(fd uintptr) {
			err = windows.SetsockoptInt(windows.Handle(fd),
				windows.SOL_SOCKET, soExclusiveAddrUse, 1)
		})
		return err
	}
	return lc.ListenPacket(context.Background(), "udp",
		fmt.Sprintf(":%d", port))
}
