//go:build darwin

package device

import "github.com/skycoin/skycoin-cx-tuntap/internal/tun"

// The adapter of macOS (utun) comes with M7. Until then Open fails with
// ErrUnsupported.

func open(string, int) (tun.Device, error) { return nil, ErrUnsupported }

func remove(string) error { return ErrUnsupported }

func permanent(error) bool { return false }
