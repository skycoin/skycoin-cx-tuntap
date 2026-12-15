//go:build darwin

package netcfg

import (
	"context"

	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// Addresses, routes and DNS of macOS come with M7. Until then Apply and
// Reset fail with ErrUnsupported.

func apply(context.Context, tun.Device, Config) error {
	return ErrUnsupported
}

func reset(tun.Device, Config) error { return ErrUnsupported }

// TunnelID is the ID of the adapter of dev as the network lock knows it.
// There is none on this system yet.
func TunnelID(tun.Device) uint64 { return 0 }

// routes6 is the routes of IPv6 of the machine. They are not read on macOS
// yet (M7): the machine there reaches the networks it is in.
func routes6() ([]route6, error) { return nil, nil }
