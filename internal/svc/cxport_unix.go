//go:build darwin || (linux && !android)

package svc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"syscall"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

// Port ownership of a CX process on macOS and on Linux (M-Fixing, part 4,
// section 5.1): "process" and "port open" are refused unless 127.0.0.1:<port>
// has a socket of the tree, and every socket on it is the tree's (cxport.go).
// How the kernel is asked for the sockets is of each system (cxport_darwin.go,
// cxport_linux.go): socketTable, connectionsOf and askToShare.

// OwnsTCPPeer asks again for the end of the program, peerWait long at
// most, and the first peerQuick asks come one right after the other.
const (
	peerWait  = 250 * time.Millisecond
	peerQuick = 20
)

// cxProcess implements cxmgr.PortOwner on macOS and on Linux.
var _ cxmgr.PortOwner = (*cxProcess)(nil)

// OwnsListener reports whether 127.0.0.1:<port> for proto ("tcp" or "udp")
// is bound by a process of this tree, and by no other program.
func (t *cxProcess) OwnsListener(proto string, port uint16) (bool, error) {
	if port == 0 {
		return false, nil
	}
	protocol, err := protocolOf(proto)
	if err != nil {
		return false, err
	}
	pids, err := groupPIDs(t.PID())
	if err != nil || len(pids) == 0 {
		return false, err
	}
	tcp, udp, err := socketTable(pids)
	if err != nil {
		return false, err
	}
	owned := ownsLoopbackUDPSocket(udp, port, pids)
	if protocol == syscall.IPPROTO_TCP {
		owned = ownsLoopbackTCPListener(tcp, port, pids)
	}
	if !owned {
		return false, nil
	}
	// The port is the tree's in the table. It is the tree's own only
	// when no other socket can come to it: one can when the socket that
	// has it asked to share. Then a connection may reach a program that
	// is not the tree's, one that is in the table or one that is not.
	return !shared(proto, port), nil
}

// OwnsTCPPeer reports whether the established connection of TCP on the
// loopback with the local port ownPort and the foreign port clientPort,
// which is the other end of the one the stack made, is a process of this
// tree.
func (t *cxProcess) OwnsTCPPeer(ownPort, clientPort uint16) (bool, error) {
	if ownPort == 0 || clientPort == 0 {
		return false, nil
	}
	pids, err := groupPIDs(t.PID())
	if err != nil || len(pids) == 0 {
		return false, err
	}
	// Whose an end is, is read from the descriptors of the processes, and the
	// end of a program, in a connection that came to its listener, is one of
	// its descriptors only once it accepted the connection. The stack asks
	// whose end it is as soon as its own dial is answered, and on a machine
	// with a load that is before the program accepted: the connection was
	// refused (the runner of the CI on macOS, 21 December 2026). So it is
	// asked again until the end is there. A program that does not accept is
	// not waited for longer than peerWait, and then it is no, as before.
	deadline := time.Now().Add(peerWait)
	for try := 1; ; try++ {
		tcp, err := connectionsOf(pids)
		if err != nil {
			return false, err
		}
		if ownsLoopbackTCPPeer(tcp, ownPort, clientPort, pids) {
			return true, nil
		}
		if try >= peerQuick {
			if !time.Now().Before(deadline) {
				return false, nil
			}
			time.Sleep(time.Millisecond)
		}
	}
}

// protocolOf is the number of the protocol that "tcp" and "udp" name.
func protocolOf(proto string) (int, error) {
	switch proto {
	case "tcp":
		return syscall.IPPROTO_TCP, nil
	case "udp":
		return syscall.IPPROTO_UDP, nil
	}
	return 0, fmt.Errorf("checking port ownership: unknown protocol %q", proto)
}

// shared says whether a socket can be bound to 127.0.0.1:<port> next to
// those that are there, asking to share. It can only when a socket that
// has the port asked to share too: then a connection may come to a
// program that is not the tree's. Such a program may be one that is not in
// the table. The socket of the probe holds the port for a moment only, and
// goes at once.
func shared(proto string, port uint16) bool {
	network := "tcp4"
	if proto == "udp" {
		network = "udp4"
	}
	var lc net.ListenConfig
	lc.Control = func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) { serr = askToShare(int(fd), proto) })
		return errors.Join(err, serr)
	}
	address := "127.0.0.1:" + strconv.Itoa(int(port))
	var closer interface{ Close() error }
	var err error
	if proto == "udp" {
		closer, err = lc.ListenPacket(context.Background(), network, address)
	} else {
		closer, err = lc.Listen(context.Background(), network, address)
	}
	if err != nil {
		return false
	}
	_ = closer.Close() // the socket of a moment: what it says goes nowhere
	return true
}
