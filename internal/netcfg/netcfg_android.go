package netcfg

import (
	"context"
	"net/netip"
	"syscall"

	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// On Android the app sets the addresses, the routes and the DNS servers of
// the adapter, and keeps the sockets of the program out of it (package
// mobile). Nothing of this package is asked for there.

const routesFirst = false

func apply(context.Context, tun.Device, Config) error { return ErrUnsupported }

func reset(tun.Device, Config) error { return ErrUnsupported }

func gone(tun.Device) error { return nil }

// TunnelID is 0: nothing asks for the adapter by a number.
func TunnelID(tun.Device) uint64 { return 0 }

func routes6() ([]route6, error) { return nil, nil }

// Bound binds no socket on Android.
type Bound struct{}

// NewBound makes a Bound.
func NewBound(uint64) *Bound { return &Bound{} }

// Interface says that no socket is bound here.
func (b *Bound) Interface(netip.Addr) (uint32, error) { return 0, ErrUnsupported }

// Close ends nothing.
func (b *Bound) Close() error { return nil }

func boundTo(string, uint32) func(syscall.RawConn) error {
	return func(syscall.RawConn) error { return ErrUnsupported }
}

// noLocalRoutes makes no route: the app gives the adapter all of them.
type noLocalRoutes struct{}

// NewLocalRoutes makes it.
func NewLocalRoutes(uint64) LocalRouter { return noLocalRoutes{} }

// Start makes nothing, and ends at once.
func (noLocalRoutes) Start(bool, bool, []netip.Prefix, func(error)) error { return nil }

// Close ends nothing.
func (noLocalRoutes) Close() ([]netip.Prefix, error) { return nil, nil }
