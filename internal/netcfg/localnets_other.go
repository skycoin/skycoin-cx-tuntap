//go:build !windows

package netcfg

// LocalRoutes is what keeps the routes of the local networks where the
// system sets no addresses and routes of its own yet: it makes none, and
// says nothing. macOS comes with M7 and Linux with M9 (the adapter itself
// comes then too).
type LocalRoutes struct{}

// NewLocalRoutes makes it for the adapter tunnel, as TunnelID gives it.
func NewLocalRoutes(tunnel uint64) LocalRouter { return &LocalRoutes{} }

// Start makes nothing, and ends at once.
func (l *LocalRoutes) Start(all4, all6 bool, whenError func(error)) error {
	return nil
}

// Close ends nothing.
func (l *LocalRoutes) Close() {}
