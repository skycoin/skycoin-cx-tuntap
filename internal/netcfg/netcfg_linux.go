//go:build linux

package netcfg

import (
	"context"

	"golang.zx2c4.com/wireguard/tun"
)

// Addresses, routes and DNS of Linux come with M9. Until then Apply and
// Reset fail with ErrUnsupported.

func apply(context.Context, tun.Device, Config) error {
	return ErrUnsupported
}

func reset(tun.Device, Config) error { return ErrUnsupported }
