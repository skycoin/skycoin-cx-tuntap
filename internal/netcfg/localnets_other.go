//go:build !windows

package netcfg

import "net/netip"

// noLocalRoutes is what keeps the routes of the local networks where the
// system sets no addresses and routes of its own yet: it makes none, and
// says nothing. macOS comes with M7 and Linux with M9 (the adapter itself
// comes then too).
type noLocalRoutes struct{}

// NewLocalRoutes makes it for the adapter tunnel, as TunnelID gives it.
func NewLocalRoutes(tunnel uint64) LocalRouter { return noLocalRoutes{} }

// Start makes nothing, and ends at once.
func (noLocalRoutes) Start(bool, bool, []netip.Prefix, func(error)) error { return nil }

// Close ends nothing.
func (noLocalRoutes) Close() ([]netip.Prefix, error) { return nil, nil }
