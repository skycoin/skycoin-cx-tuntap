//go:build linux

package netcfg

import (
	"context"

	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// Addresses, routes and DNS of Linux come with M9. Until then Apply and
// Reset fail with ErrUnsupported.

// routesFirst (netcfg.go) is of no account while Linux sets nothing; M9
// says which order it is.
const routesFirst = true

func apply(context.Context, tun.Device, Config) error {
	return ErrUnsupported
}

func reset(tun.Device, Config) error { return ErrUnsupported }

// gone has nothing to take away while Linux sets nothing (M9).
func gone(tun.Device) error { return nil }

// TunnelID is the ID of the adapter of dev as the network lock knows it.
// There is none on this system yet.
func TunnelID(tun.Device) uint64 { return 0 }

// routes6 is the routes of IPv6 of the machine. They are not read on Linux
// yet (M9): the machine there reaches the networks it is in.
func routes6() ([]route6, error) { return nil, nil }
