//go:build darwin

package svc

// What the service of macOS (M7) needs of a firewall: nothing. The
// adapter needs no rule that lets what the filter passed come in, as it
// does on Windows: pf has no rule of the kind, and what comes in on the
// adapter is the lock that decides (package lock).

// RemoveRule does nothing: there is no rule to take away (see Firewall).
func (Firewall) RemoveRule() error { return nil }

// AllowTunnel does nothing: there is no firewall rule to make on this
// system yet (see Firewall).
func (Firewall) AllowTunnel(string) error { return nil }

// RemoveTunnelRule does nothing: there is no rule to take away.
func (Firewall) RemoveTunnelRule() error { return nil }

// RemoveRules does nothing: there is no rule to take away.
func (Firewall) RemoveRules() error { return nil }
