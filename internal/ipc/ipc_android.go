package ipc

import (
	"context"
	"net"
)

// The app of Android hands the program its sockets itself (package mobile):
// there is no local socket of the machine, and nothing here is asked for.

func listen() (net.Listener, error) { return nil, ErrUnsupported }

func dialContext(context.Context) (net.Conn, error) {
	return nil, ErrUnsupported
}
