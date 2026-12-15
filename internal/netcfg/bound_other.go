//go:build !windows

package netcfg

import (
	"context"
	"net"
	"net/netip"
)

// On this system no socket is bound yet: it comes with M7 for macOS and
// M9 for Linux (IP_BOUND_IF, and SO_BINDTODEVICE or a mark). A Bound here
// answers every socket that there is no support, so that a machine with
// no transport cannot come up half way.

// Bound makes the sockets of the stack leave by the network card while
// the adapter has the route to everything (bound_windows.go).
type Bound struct{}

// NewBound makes a Bound that passes the routes of the adapter over.
func NewBound(uint64) *Bound { return &Bound{} }

// Close ends the asking of the system.
func (b *Bound) Close() error { return nil }

// Dial is Bound.Dial (bound_windows.go).
func (b *Bound) Dial(context.Context, string, netip.AddrPort) (net.Conn, error) {
	return nil, ErrUnsupported
}

// ListenPacket is Bound.ListenPacket (bound_windows.go).
func (b *Bound) ListenPacket(string, *net.UDPAddr, netip.Addr) (net.PacketConn, error) {
	return nil, ErrUnsupported
}

// ListenEcho is Bound.ListenEcho (bound_windows.go).
func (b *Bound) ListenEcho(string, string) (net.PacketConn, error) {
	return nil, ErrUnsupported
}

// Interface is Bound.Interface (bound_windows.go).
func (b *Bound) Interface(netip.Addr) (uint32, error) { return 0, ErrUnsupported }

// Way6 is Bound.Way6 (bound_windows.go).
func (b *Bound) Way6() error { return ErrUnsupported }
