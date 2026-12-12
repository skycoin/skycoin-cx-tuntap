//go:build darwin

package netcfg

import (
	"context"

	"golang.zx2c4.com/wireguard/tun"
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
// yet (M7): a hub there reaches the networks it is in.
func routes6() ([]route6, error) { return nil, nil }

// UDPPortFree says whether a hub can listen on the UDP port. On this
// system the bind of WireGuard fails by itself when another program has
// the port, so there is nothing to ask before it.
func UDPPortFree(uint16) error { return nil }
