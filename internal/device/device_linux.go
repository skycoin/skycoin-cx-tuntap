//go:build linux

package device

import "github.com/skycoin/skycoin-cx-tuntap/internal/tun"

// The adapter of Linux (/dev/net/tun) comes with M9. Until then Open
// fails with ErrUnsupported.

func open(string, int) (tun.Device, error) { return nil, ErrUnsupported }

func remove(string) error { return ErrUnsupported }

func permanent(error) bool { return false }
