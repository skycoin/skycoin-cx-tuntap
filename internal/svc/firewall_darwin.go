//go:build darwin

package svc

// A hub needs no firewall rule on this system yet: the service comes with
// M7, and with it what the firewall of macOS needs.

// AllowHub does nothing (see Firewall).
func (Firewall) AllowHub(uint16) error { return nil }
