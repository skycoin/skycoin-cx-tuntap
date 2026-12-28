//go:build linux

package svc

// No rule of a firewall is needed: tuntap listens on no port of the machine, and
// what the stack sends on is answered. The rules of the network lock are in
// package lock.

// RemoveRule does nothing: there is no rule to take away (see Firewall).
func (Firewall) RemoveRule() error { return nil }

// AllowTunnel does nothing: there is no firewall rule to make on this
// system (see Firewall).
func (Firewall) AllowTunnel(string) error { return nil }

// RemoveTunnelRule does nothing: there is no rule to take away.
func (Firewall) RemoveTunnelRule() error { return nil }

// RemoveRules does nothing: there is no rule to take away.
func (Firewall) RemoveRules() error { return nil }
