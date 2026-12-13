//go:build darwin

package svc

// The service and what it needs of a firewall come with M7.

// RemoveRule does nothing: there is no rule to take away (see Firewall).
func (Firewall) RemoveRule() error { return nil }

// AllowTunnel does nothing: there is no firewall rule to make on this
// system yet (see Firewall).
func (Firewall) AllowTunnel(string) error { return nil }

// RemoveTunnelRule does nothing: there is no rule to take away.
func (Firewall) RemoveTunnelRule() error { return nil }

// RemoveRules does nothing: there is no rule to take away.
func (Firewall) RemoveRules() error { return nil }
