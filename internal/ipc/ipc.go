package ipc

import (
	"context"
	"errors"
	"net"
)

// What can be wrong when the CLI cannot reach the server. The CLI says for
// each what to do.
var (
	// ErrNotRunning: no server listens on the socket.
	ErrNotRunning = errors.New("the tuntap service is not running")
	// ErrDenied: this process may not open the socket.
	ErrDenied = errors.New("access to the tuntap service is denied")
	// ErrRunning: a server already listens on the socket.
	ErrRunning = errors.New("another tuntap server is already running")
	// ErrUnsupported: this system has no local socket (Android: the app
	// asks its server itself).
	ErrUnsupported = errors.New(
		"the local socket is not supported on this system")
)

// Listen opens the local socket for the server. It fails when another
// server already has it: two servers would fight over the adapter.
func Listen() (net.Listener, error) { return listen() }

// DialContext connects to the server. It gives up when ctx ends.
func DialContext(ctx context.Context) (net.Conn, error) {
	return dialContext(ctx)
}
