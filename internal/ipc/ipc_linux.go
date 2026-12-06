//go:build linux

package ipc

import (
	"context"
	"net"
)

// The local socket of Linux, a Unix socket that only root can open, comes
// with M9. Until then every part fails with ErrUnsupported.

func listen() (net.Listener, error) { return nil, ErrUnsupported }

func dialContext(context.Context) (net.Conn, error) {
	return nil, ErrUnsupported
}
