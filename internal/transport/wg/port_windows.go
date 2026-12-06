//go:build windows

package wg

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

// portIsFree says whether a hub can listen on the UDP port.
//
// Windows lets a second socket bind a UDP port that another one has: the
// two share it, and a packet goes to one of them, with no word to anybody.
// WireGuard binds without SO_EXCLUSIVEADDRUSE, so its bind does not fail
// when another program has the port. So the port is asked for first, and
// exclusively: that fails when anything has it.
//
// Nothing stops a program that comes later from sharing the port, since the
// socket of WireGuard is not exclusive. That is how WireGuard binds.
func portIsFree(port uint16) error {
	for _, network := range []string{"udp4", "udp6"} {
		holder, err := listenExclusive(network, port)
		if err != nil {
			return err
		}
		if err := holder.Close(); err != nil {
			return err
		}
	}
	return nil
}

// listenExclusive makes a UDP socket on the port that lets no other socket
// bind it, as a program does that means to own a port. The caller closes it.
func listenExclusive(network string, port uint16) (net.PacketConn, error) {
	var lc net.ListenConfig
	lc.Control = func(_, _ string, c syscall.RawConn) error {
		var err error
		c.Control(func(fd uintptr) {
			err = windows.SetsockoptInt(windows.Handle(fd),
				windows.SOL_SOCKET, soExclusiveAddrUse, 1)
		})
		return err
	}
	return lc.ListenPacket(context.Background(), network,
		fmt.Sprintf(":%d", port))
}
