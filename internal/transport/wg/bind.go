package wg

import (
	"errors"
	"syscall"

	"golang.zx2c4.com/wireguard/conn"
)

// wsaEConnReset is WSAECONNRESET, the error of a socket of Windows that
// says "the connection was reset". In the bind of WireGuard on Windows it
// is what a receive gives after the socket sent to a port where nothing
// listens (see newBind). x/sys/windows has it too, in a file that is built
// for Windows alone.
const wsaEConnReset = syscall.Errno(10054)

// newBind is the bind of WireGuard, with a receive that goes on after a
// reset of the connection.
//
// A machine of the tunnel goes away, or its service restarts: the port
// where it was heard is closed. This machine sends to it for a moment
// still, since it answers a packet that was in flight, or has one of its
// own to send. Windows says then "port unreachable", and reports that to
// the socket that sent, at its next receive, as a reset of the connection
// (WSAECONNRESET). WireGuard ends the goroutine that receives for a family
// on an error that is not temporary, and this is one: from then on it
// hears nothing more on IPv4, from no peer, until the program is started
// anew. Seen on a runner of GitHub on 2026-12-08, in the evidence of M3
// (TestTheHubHearsAClientThatWentAndCameBack).
//
// A socket of Go's net does not get the reset: Go switches it off with
// SIO_UDP_CONNRESET (net/fd_windows.go). The bind of WireGuard on Windows
// is not one of Go's net: it makes its sockets with registered I/O, and
// the socket stays as WireGuard makes it (as with SO_EXCLUSIVEADDRUSE, in
// internal/netcfg/port_windows.go). So the reset is taken out of what the receive gives
// WireGuard: the receive goes on after it, as it goes on after an error
// that is temporary. The request of the socket that failed is put back by
// the bind itself, before it gives the error.
//
// On macOS and on Linux no bind gives the error, and the wrapper changes
// nothing there.
func newBind() conn.Bind {
	return bindNoReset{conn.NewDefaultBind()}
}

// bindNoReset is a bind whose functions of receive say nothing of a reset
// of the connection.
type bindNoReset struct {
	conn.Bind
}

// Open is the bind's own, with each function of receive wrapped.
func (b bindNoReset) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := b.Bind.Open(port)
	for i, receive := range fns {
		fns[i] = func(packets [][]byte, sizes []int,
			eps []conn.Endpoint) (int, error) {
			n, err := receive(packets, sizes, eps)
			if errors.Is(err, wsaEConnReset) {
				return 0, nil
			}
			return n, err
		}
	}
	return fns, actualPort, err
}
